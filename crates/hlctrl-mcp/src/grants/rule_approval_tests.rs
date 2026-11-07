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
    json!({"type": "project", "node": "charlie", "project": name})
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
