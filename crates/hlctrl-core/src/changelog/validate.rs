//! Validation logic for changelog entries.
//!
//! Ports `cmd_changelog validate` from `hl-changelog.sh` (~lines 470-531).

use std::sync::LazyLock;

use regex::Regex;

use crate::error::{HlError, Result};
use crate::inventory::Inventory;

use super::frontmatter::ChangelogEntry;

/// Regex that validates `YYYY-MM-DD` date format — compiled once.
static DATE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d{4}-\d{2}-\d{2}$").expect("static regex is valid"));

/// Validate a [`ChangelogEntry`] against the schema and the node inventory.
///
/// Errors:
/// - `Schema { field: "date" }` — date is missing or does not match `YYYY-MM-DD`.
/// - `Schema { field: "summary" }` — summary is empty or the literal string `"null"`.
/// - `UnknownNode { node }` — a node in `entry.nodes` is not in the inventory.
pub fn validate_entry(entry: &ChangelogEntry, inv: &Inventory) -> Result<()> {
    // Validate date format.
    if !DATE_RE.is_match(&entry.date) {
        return Err(HlError::Schema {
            field: "date".to_string(),
            message: format!("must match YYYY-MM-DD (got {:?})", entry.date),
        });
    }

    // Validate summary.
    if entry.summary.is_empty() || entry.summary == "null" {
        return Err(HlError::Schema {
            field: "summary".to_string(),
            message: "summary is required and must not be \"null\"".to_string(),
        });
    }
    if entry.summary.contains('\n') || entry.summary.contains('\r') {
        return Err(HlError::Schema {
            field: "summary".to_string(),
            message: "summary must not contain newline characters".to_string(),
        });
    }

    // Validate each node against the inventory.
    for node in &entry.nodes {
        if !inv.contains(node) {
            return Err(HlError::UnknownNode { node: node.clone() });
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const INVENTORY_YAML: &str = r#"
nodes:
    charlie:
        ssh_host: charlie.local
        ssh_user: deploy
        zfs: false
    bravo:
        ssh_host: bravo.local
        ssh_user: deploy
        zfs: true
"#;

    fn make_inv() -> Inventory {
        Inventory::from_str(INVENTORY_YAML).expect("fixture must parse")
    }

    fn good_entry() -> ChangelogEntry {
        ChangelogEntry {
            date: "2026-06-06".to_string(),
            summary: "Add Jellyfin".to_string(),
            nodes: vec!["charlie".to_string()],
            tags: vec!["media".to_string()],
            issues: vec![1],
            body: None,
        }
    }

    #[test]
    fn valid_entry_passes() {
        let inv = make_inv();
        let entry = good_entry();
        assert!(validate_entry(&entry, &inv).is_ok());
    }

    #[test]
    fn bad_date_returns_schema_error() {
        let inv = make_inv();
        let mut entry = good_entry();
        entry.date = "06-06-2026".to_string(); // Wrong format.
        let err = validate_entry(&entry, &inv).expect_err("should fail");
        match err {
            HlError::Schema { field, .. } => assert_eq!(field, "date"),
            other => panic!("expected Schema{{date}}, got {other:?}"),
        }
    }

    #[test]
    fn empty_date_returns_schema_error() {
        let inv = make_inv();
        let mut entry = good_entry();
        entry.date = String::new();
        let err = validate_entry(&entry, &inv).expect_err("should fail");
        match err {
            HlError::Schema { field, .. } => assert_eq!(field, "date"),
            other => panic!("expected Schema{{date}}, got {other:?}"),
        }
    }

    #[test]
    fn empty_summary_returns_schema_error() {
        let inv = make_inv();
        let mut entry = good_entry();
        entry.summary = String::new();
        let err = validate_entry(&entry, &inv).expect_err("should fail");
        match err {
            HlError::Schema { field, .. } => assert_eq!(field, "summary"),
            other => panic!("expected Schema{{summary}}, got {other:?}"),
        }
    }

    #[test]
    fn null_summary_returns_schema_error() {
        let inv = make_inv();
        let mut entry = good_entry();
        entry.summary = "null".to_string();
        let err = validate_entry(&entry, &inv).expect_err("should fail");
        match err {
            HlError::Schema { field, .. } => assert_eq!(field, "summary"),
            other => panic!("expected Schema{{summary}}, got {other:?}"),
        }
    }

    #[test]
    fn newline_in_summary_returns_schema_error() {
        let inv = make_inv();
        let mut entry = good_entry();
        entry.summary = "first line\nsecond line".to_string();
        let err = validate_entry(&entry, &inv).expect_err("should fail on embedded newline");
        match err {
            HlError::Schema { field, message } => {
                assert_eq!(field, "summary");
                assert!(
                    message.contains("newline"),
                    "error message should mention newline: {message}"
                );
            }
            other => panic!("expected Schema{{summary}}, got {other:?}"),
        }
    }

    #[test]
    fn carriage_return_in_summary_returns_schema_error() {
        let inv = make_inv();
        let mut entry = good_entry();
        entry.summary = "first line\rsecond part".to_string();
        let err = validate_entry(&entry, &inv).expect_err("should fail on embedded CR");
        match err {
            HlError::Schema { field, .. } => assert_eq!(field, "summary"),
            other => panic!("expected Schema{{summary}}, got {other:?}"),
        }
    }

    #[test]
    fn unknown_node_returns_unknown_node_error() {
        let inv = make_inv();
        let mut entry = good_entry();
        entry.nodes = vec!["nonexistent-node".to_string()];
        let err = validate_entry(&entry, &inv).expect_err("should fail");
        match err {
            HlError::UnknownNode { node } => {
                assert_eq!(node, "nonexistent-node")
            }
            other => panic!("expected UnknownNode, got {other:?}"),
        }
    }

    #[test]
    fn entry_with_no_nodes_passes() {
        let inv = make_inv();
        let mut entry = good_entry();
        entry.nodes = vec![];
        assert!(validate_entry(&entry, &inv).is_ok());
    }

    #[test]
    fn multiple_valid_nodes_pass() {
        let inv = make_inv();
        let mut entry = good_entry();
        entry.nodes = vec!["charlie".to_string(), "bravo".to_string()];
        assert!(validate_entry(&entry, &inv).is_ok());
    }
}
