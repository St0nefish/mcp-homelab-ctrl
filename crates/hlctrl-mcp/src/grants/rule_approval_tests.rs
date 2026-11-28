//! Rule-level `approval` on allow rules: validation, resolution, patching,
//! and how a change shows in the diff and the description.

use super::*;
use serde_json::json;

fn spec(v: serde_json::Value) -> GrantSpec {
    serde_json::from_value(v).unwrap()
}

fn patch(v: serde_json::Value) -> GrantPatch {
    GrantPatch::parse(v).unwrap()
}

fn project(name: &str) -> serde_json::Value {
    json!({"type": "project", "node": "box4", "project": name})
}

/// A rule without `approval` is stored as it always was; one with it
/// survives the round trip.
#[test]
fn a_rule_approval_roundtrips_and_a_plain_rule_is_unchanged() {
    let plain = super::tests::sample_spec();
    assert!(!serde_json::to_string(&plain).unwrap().contains("approval"));

    let with = spec(json!({"allow": [
        {"ops": ["compose.restart", "compose.up"], "target": project("jellyfin"),
         "approval": {"compose.restart": "required", "homelab_compose": "not_required"}}]}));
    let text = serde_json::to_string(&with).unwrap();
    assert_eq!(serde_json::from_str::<GrantSpec>(&text).unwrap(), with);
    assert_eq!(
        with.rules()[0].approval.get("compose.restart"),
        Some(&Approval::Required)
    );
}

/// A key must be an op the rule lists or the tool of one of them.
#[test]
fn a_rule_approval_key_must_name_the_rules_op_or_tool() {
    let rule = |key: &str| {
        GrantSpec::parse(json!({"allow": [
            {"ops": ["file.read"], "target": project("a")},
            {"ops": ["compose.restart"], "target": project("b"),
             "approval": {key: "required"}}]}))
    };
    assert!(rule("compose.restart").is_ok());
    assert!(rule("homelab_compose").is_ok());
    for bad in ["file.read", "homelab_file_read", "compose.up", "nonsense"] {
        let err = rule(bad).unwrap_err();
        assert_eq!(err.code(), "rule_approval_not_in_rule", "{bad}");
        assert_eq!(err.index(), Some(1), "{bad}");
    }
}

/// A stored rule with a key it could no longer be written with still loads,
/// and resolves nothing.
#[test]
fn a_stored_rule_approval_key_is_kept_not_refused() {
    let text = json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"homelab_logs": "required"}}]})
    .to_string();
    let loaded = GrantSpec::from_stored(&text).unwrap();
    assert!(!loaded.advertises_approval("homelab_compose", false));
    assert!(!loaded.advertises_approval("homelab_logs", false));
}

#[test]
fn rule_approval_resolution() {
    let none = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a")}]}));
    // No override anywhere: the tool's default, either way.
    assert!(none.advertises_approval("homelab_compose", true));
    assert!(!none.advertises_approval("homelab_compose", false));

    // Grant-level entry only: as before.
    let grant_level = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a")}],
        "approval": {"homelab_compose": "required"}}));
    assert!(grant_level.advertises_approval("homelab_compose", false));

    // A rule loosens a required default.
    let loosened = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"homelab_compose": "not_required"}}]}));
    assert!(!loosened.advertises_approval("homelab_compose", true));

    // A rule tightens over a grant-level not_required.
    let tightened = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"compose.restart": "required"}}],
        "approval": {"homelab_compose": "not_required"}}));
    assert!(tightened.advertises_approval("homelab_compose", false));

    // Rule-level beats grant-level where it loosens.
    let rule_over_grant = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"homelab_compose": "not_required"}}],
        "approval": {"homelab_compose": "required"}}));
    assert!(!rule_over_grant.advertises_approval("homelab_compose", true));

    // Two rules disagree: the stricter wins.
    let disagree = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"homelab_compose": "not_required"}},
        {"ops": ["compose.restart"], "target": project("b"),
         "approval": {"homelab_compose": "required"}}]}));
    assert!(disagree.advertises_approval("homelab_compose", false));

    // One rule loosens, another is silent on a default-required tool: the
    // silent rule keeps the default, so the tool stays flagged.
    let silent = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"homelab_compose": "not_required"}},
        {"ops": ["compose.restart"], "target": project("b")}]}));
    assert!(silent.advertises_approval("homelab_compose", true));

    // Both rules loosen: the tool is unflagged.
    let both = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"homelab_compose": "not_required"}},
        {"ops": ["compose.restart"], "target": project("b"),
         "approval": {"homelab_compose": "not_required"}}]}));
    assert!(!both.advertises_approval("homelab_compose", true));

    // The op key beats the tool name within a rule; a sibling op of the same
    // rule that resolves required still flags the tool.
    let op_over_tool = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"homelab_compose": "required", "compose.restart": "not_required"}}]}));
    assert!(!op_over_tool.advertises_approval("homelab_compose", true));
    let sibling = spec(json!({"allow": [
        {"ops": ["compose.restart", "compose.up"], "target": project("a"),
         "approval": {"compose.restart": "not_required"}}]}));
    assert!(sibling.advertises_approval("homelab_compose", true));

    // A rule's override governs only the tools its own ops belong to.
    let other_tool = spec(json!({"allow": [
        {"ops": ["compose.restart", "logs.read"], "target": project("a"),
         "approval": {"compose.restart": "not_required"}}]}));
    assert!(other_tool.advertises_approval("homelab_logs", true));
    assert!(!other_tool.advertises_approval("homelab_compose", true));
}

#[test]
fn a_patch_merge_keeps_the_stricter_rule_approval_and_remove_add_loosens() {
    let base = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"homelab_compose": "not_required", "compose.restart": "required"}}]}));
    let merged = base
        .patched(patch(json!({"add_rules": [
            {"ops": ["compose.up"], "target": project("a"),
             "approval": {"homelab_compose": "required", "compose.restart": "not_required"}}]})))
        .unwrap();
    let rule = &merged.rules()[0];
    assert_eq!(rule.ops.len(), 2);
    assert_eq!(
        rule.approval.get("homelab_compose"),
        Some(&Approval::Required)
    );
    assert_eq!(
        rule.approval.get("compose.restart"),
        Some(&Approval::Required)
    );

    let loosened = merged
        .patched(patch(json!({
            "remove_rules": [project("a")],
            "add_rules": [{"ops": ["compose.restart", "compose.up"], "target": project("a"),
                           "approval": {"homelab_compose": "not_required"}}]})))
        .unwrap();
    assert_eq!(
        loosened.rules()[0].approval.get("homelab_compose"),
        Some(&Approval::NotRequired)
    );

    // A patch rule's bad key is refused as a whole spec's is.
    let err = base
        .patched(patch(json!({"add_rules": [
            {"ops": ["file.read"], "target": project("b"),
             "approval": {"homelab_logs": "required"}}]})))
        .unwrap_err();
    assert_eq!(err.code(), "rule_approval_not_in_rule");
}

/// The resolved flag change is reported even when no override was edited:
/// an op added to a rule that carries a tool-level key flips the tool.
#[test]
fn advertised_changes_report_the_resolved_flag() {
    let default_flagged = |tool: &str| tool == "homelab_compose_remove";
    let before = spec(json!({"allow": [
        {"ops": ["compose.up"], "target": project("a"),
         "approval": {"compose.up": "not_required", "homelab_compose": "required"}}]}));
    let after = before
        .patched(patch(json!({"add_rules": [
            {"ops": ["compose.restart"], "target": project("a")}]})))
        .unwrap();
    // Before, the op key wins for the only op the rule lists, so the tool is
    // unflagged; the added op resolves through the tool-level key, so it is
    // flagged. No override was edited, and `diff_specs` shows none changed.
    assert!(
        diff_specs(Some(&before), &after)
            .rule_approval_changes
            .is_empty()
    );
    assert_eq!(
        advertised_changes(Some(&before), &after, default_flagged),
        [AdvertisedChange {
            tool: "homelab_compose".into(),
            before: false,
            after: true,
        }]
    );

    // A grant-level entry changes the flag of a rule that sets nothing; the
    // rule that sets its own op key is unmoved by it.
    let loose = spec(json!({"allow": [
        {"ops": ["compose.up"], "target": project("a")}]}));
    let widened = loose
        .patched(patch(
            json!({"set_approval": {"homelab_compose": "required"}}),
        ))
        .unwrap();
    assert_eq!(
        advertised_changes(Some(&loose), &widened, default_flagged),
        [AdvertisedChange {
            tool: "homelab_compose".into(),
            before: false,
            after: true,
        }]
    );

    // A create is compared with the defaults; a tool the grant cannot see is
    // not reported.
    let down = spec(json!({"allow": [
        {"ops": ["compose.down"], "target": project("a"),
         "approval": {"homelab_compose_remove": "not_required"}}]}));
    assert_eq!(
        advertised_changes(None, &down, default_flagged),
        [AdvertisedChange {
            tool: "homelab_compose_remove".into(),
            before: true,
            after: false,
        }]
    );
}

#[test]
fn a_rule_approval_change_shows_in_the_diff_and_the_description() {
    let before = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a")}]}));
    let after = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"compose.restart": "required"}}]}));
    let diff = diff_specs(Some(&before), &after);
    assert!(diff.added.is_empty() && diff.removed.is_empty());
    assert_eq!(
        diff.rule_approval_changes,
        [RuleApprovalChange {
            target: serde_json::from_value(project("a")).unwrap(),
            key: "compose.restart".into(),
            before: None,
            after: Some(Approval::Required),
        }]
    );
    assert_eq!(
        diff_specs(Some(&after), &after),
        SpecDiff::default(),
        "an unchanged spec diffs empty"
    );
    // A create counts every rule-level entry as added.
    assert_eq!(diff_specs(None, &after).rule_approval_changes.len(), 1);
    assert!(
        describe(&after).contains("Rule 1: `compose.restart` is listed as needing"),
        "{}",
        describe(&after)
    );
}

/// `propose` is a third approval value: it reads and writes as `propose`,
/// is accepted at both levels, and is never advertised as the approval flag
/// (the grant makes no direct call of the op, so there is nothing to prompt).
#[test]
fn propose_roundtrips_and_is_not_an_advertised_flag() {
    let rule_level = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"compose.restart": "propose"}}]}));
    let text = serde_json::to_string(&rule_level).unwrap();
    assert!(text.contains(r#""compose.restart":"propose""#), "{text}");
    assert_eq!(
        serde_json::from_str::<GrantSpec>(&text).unwrap(),
        rule_level
    );
    assert_eq!(
        rule_level.rules()[0].approval.get("compose.restart"),
        Some(&Approval::Propose)
    );
    // Not flagged, even where the tool's default is required.
    assert!(!rule_level.advertises_approval("homelab_compose", true));
    assert!(!rule_level.advertises_approval("homelab_compose", false));

    let grant_level = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a")}],
        "approval": {"homelab_compose": "propose"}}));
    assert_eq!(
        grant_level.approval("homelab_compose"),
        Some(Approval::Propose)
    );
    assert!(!grant_level.advertises_approval("homelab_compose", true));

    // A key a rule does not list is still refused, whatever its value.
    let err = GrantSpec::parse(json!({"allow": [
        {"ops": ["file.read"], "target": project("a"),
         "approval": {"compose.restart": "propose"}}]}))
    .unwrap_err();
    assert_eq!(err.code(), "rule_approval_not_in_rule");
    // An unknown value is refused.
    assert!(
        GrantSpec::parse(json!({"allow": [
            {"ops": ["compose.restart"], "target": project("a"),
             "approval": {"compose.restart": "proposal"}}]}))
        .is_err()
    );
}

/// Where two settings of one key merge, `propose` is stricter than
/// `required`, which is stricter than `not_required`.
#[test]
fn propose_is_the_strictest_setting_when_settings_merge() {
    use Approval::{NotRequired, Propose, Required};
    for (a, b, want) in [
        (NotRequired, Required, Required),
        (Required, NotRequired, Required),
        (Required, Propose, Propose),
        (Propose, NotRequired, Propose),
        (NotRequired, Propose, Propose),
        (Propose, Propose, Propose),
    ] {
        assert_eq!(a.stricter_of(b), want, "{a:?} {b:?}");
    }

    // A patch merge keeps the stricter setting of a key both set.
    let base = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"compose.restart": "required"}}]}));
    let merged = base
        .patched(patch(json!({"add_rules": [
            {"ops": ["compose.up"], "target": project("a"),
             "approval": {"compose.restart": "propose"}}]})))
        .unwrap();
    assert_eq!(
        merged.rules()[0].approval.get("compose.restart"),
        Some(&Approval::Propose)
    );
    let kept = merged
        .patched(patch(json!({"add_rules": [
            {"ops": ["compose.stop"], "target": project("a"),
             "approval": {"compose.restart": "not_required"}}]})))
        .unwrap();
    assert_eq!(
        kept.rules()[0].approval.get("compose.restart"),
        Some(&Approval::Propose)
    );

    // A former tool name carries a `propose` across rather than dropping it,
    // and it beats a `required` the same tool also names.
    let (keys, dropped) = current_approval_keys(
        [
            ("homelab_compose_down".to_string(), Propose),
            ("homelab_compose_remove".to_string(), Required),
        ]
        .into(),
    );
    assert!(dropped.is_empty());
    assert_eq!(keys.get("homelab_compose_remove"), Some(&Propose));
}

/// The schema lists `propose` as an approval value, and the description of
/// a spec says what it means.
#[test]
fn propose_is_in_the_schema_and_the_description() {
    let doc = schema(|_| false, 10080);
    assert_eq!(
        doc["constraints"]["approval_values"],
        json!(["required", "not_required", "propose"])
    );
    assert!(
        doc["spec"]["approval"]
            .as_str()
            .unwrap()
            .contains("propose")
    );
    assert!(
        doc["spec"]["rule_approval"]
            .as_str()
            .unwrap()
            .contains("propose")
    );
    let proposed = spec(json!({"allow": [
        {"ops": ["compose.restart", "logs.read"], "target": project("a"),
         "approval": {"compose.restart": "propose"}}],
        "approval": {"homelab_compose": "propose"}}));
    let text = describe(&proposed);
    assert!(
        text.contains("Rule 1: `compose.restart` is propose-only"),
        "{text}"
    );
    assert!(
        text.contains("Approval: `homelab_compose` is propose-only"),
        "{text}"
    );
}

/// `proposes_only`: per covering rule, op entry, then tool entry, then the
/// grant-level entry; the stricter wins across covering rules, and a rule
/// that does not cover the target has no say.
#[test]
fn proposes_only_folds_the_covering_rules() {
    let at = |name: &str| OpTarget::Project {
        node: "box4".into(),
        project: name.into(),
        root: None,
    };
    let tool = Some("homelab_compose");
    let s = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"compose.restart": "propose"}},
        {"ops": ["compose.restart", "compose.up"], "target": project("b")}]}));
    assert!(s.proposes_only("compose.restart", tool, Some(&at("a"))));
    assert!(!s.proposes_only("compose.restart", tool, Some(&at("b"))));
    assert!(!s.proposes_only("compose.up", tool, Some(&at("b"))));
    // A list tool has no one target: any rule listing the op decides.
    assert!(s.proposes_only("compose.restart", tool, None));

    // The grant-level entry applies where a rule is silent, and a rule's
    // own entry beats it.
    let g = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a")},
        {"ops": ["compose.restart"], "target": project("b"),
         "approval": {"compose.restart": "not_required"}}],
        "approval": {"homelab_compose": "propose"}}));
    assert!(g.proposes_only("compose.restart", tool, Some(&at("a"))));
    assert!(!g.proposes_only("compose.restart", tool, Some(&at("b"))));
    // Outside a call (no tool), only the rules' op entries apply.
    assert!(!g.proposes_only("compose.restart", None, Some(&at("a"))));

    // Two rules cover one target and disagree: propose wins.
    let both = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": {"type": "node", "node": "box4"},
         "approval": {"homelab_compose": "not_required"}},
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"homelab_compose": "propose"}}]}));
    assert!(both.proposes_only("compose.restart", tool, Some(&at("a"))));
    assert!(!both.proposes_only("compose.restart", tool, Some(&at("c"))));

    // `required` is not `propose`.
    let req = spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"compose.restart": "required"}}]}));
    assert!(!req.proposes_only("compose.restart", tool, Some(&at("a"))));
}

/// `propose` is only for a tool a proposal can hold as a step, or one of its
/// ops: anywhere else it would make the op uncallable and unproposable.
#[test]
fn propose_is_refused_on_a_tool_a_proposal_cannot_hold() {
    let at_rule = GrantSpec::parse(json!({"allow": [
        {"ops": ["file.write"], "target": project("a"),
         "approval": {"homelab_file_write": "propose"}}]}))
    .unwrap_err();
    assert_eq!(at_rule.code(), "propose_not_proposable", "{at_rule}");
    assert_eq!(at_rule.index(), Some(0));
    let at_op = GrantSpec::parse(json!({"allow": [
        {"ops": ["compose.restart", "file.write"], "target": project("a")},
        {"ops": ["file.write"], "target": project("b"),
         "approval": {"file.write": "propose"}}]}))
    .unwrap_err();
    assert_eq!(at_op.code(), "propose_not_proposable", "{at_op}");
    assert_eq!(at_op.index(), Some(1));
    let at_grant = GrantSpec::parse(json!({"allow": [
        {"ops": ["file.write"], "target": project("a")}],
        "approval": {"homelab_file_write": "propose"}}))
    .unwrap_err();
    assert_eq!(at_grant.code(), "propose_not_proposable", "{at_grant}");
    assert_eq!(at_grant.index(), None);
    assert!(REFUSAL_CODES.contains(&"propose_not_proposable"));
    // The message is one sentence: no run of spaces from a lost line
    // continuation.
    assert!(!at_rule.to_string().contains("  "), "{at_rule}");
    // A preflight op is never propose-only, so `propose` on it is refused.
    let at_preflight = GrantSpec::parse(json!({"allow": [
        {"ops": ["compose.down", "compose.remove_preflight"], "target": project("a"),
         "approval": {"compose.remove_preflight": "propose"}}]}))
    .unwrap_err();
    assert_eq!(
        at_preflight.code(),
        "propose_not_proposable",
        "{at_preflight}"
    );
    assert_eq!(at_preflight.index(), Some(0));
    // `required` on the same key is still fine, and a proposable tool or op
    // takes `propose` at either level.
    spec(json!({"allow": [
        {"ops": ["file.write"], "target": project("a"),
         "approval": {"homelab_file_write": "required"}}]}));
    spec(json!({"allow": [
        {"ops": ["compose.restart"], "target": project("a"),
         "approval": {"homelab_compose": "propose"}}],
        "approval": {"homelab_compose": "propose"}}));
}

/// A tool-level `propose` on `homelab_compose_remove` leaves its read-only
/// preflight directly callable; the ops that change something stay
/// propose-only.
#[test]
fn a_proposed_tool_keeps_its_preflight_callable() {
    let s = spec(json!({"allow": [
        {"ops": ["compose.down", "compose.remove_preflight"], "target": project("a"),
         "approval": {"homelab_compose_remove": "propose"}}]}));
    let tool = Some("homelab_compose_remove");
    let at = |name: &str| OpTarget::Project {
        node: "box4".into(),
        project: name.into(),
        root: None,
    };
    assert!(s.proposes_only("compose.down", tool, Some(&at("a"))));
    assert!(!s.proposes_only("compose.remove_preflight", tool, Some(&at("a"))));
    assert!(!s.proposes_only("compose.remove_preflight", tool, None));
    let g = spec(json!({"allow": [
        {"ops": ["compose.down", "compose.remove_preflight"], "target": project("a")}],
        "approval": {"homelab_compose_remove": "propose"}}));
    assert!(g.proposes_only("compose.down", tool, Some(&at("a"))));
    assert!(!g.proposes_only("compose.remove_preflight", tool, Some(&at("a"))));
}
