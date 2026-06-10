//! Changelog module — file-per-entry change log for homelab-ctl.
//!
//! Entries live in `<data_root>/changes/` as Markdown files with YAML
//! frontmatter, exactly matching the format produced by `hl-changelog.sh`.
//! This module adds git+Gitea landing (PR-based) on top.

mod frontmatter;
mod slug;
pub mod validate;

pub use frontmatter::ChangelogEntry;

use std::collections::HashSet;

use chrono::Local;

use crate::config::Config;
use crate::error::{HlError, Result};
use crate::git::GitRepo;
use crate::gitea::GiteaOps;
use crate::inventory::Inventory;
use crate::types::{ChangelogAddResult, ChangelogEntrySummary, ChangelogListResult};

// ---------------------------------------------------------------------------
// Public filter / report types (defined here, not in types.rs)
// ---------------------------------------------------------------------------

/// Filter parameters for [`changelog_list`].
#[derive(Debug, Default, Clone)]
pub struct ChangelogFilter {
    /// Only entries whose `nodes` list contains this value.
    pub node: Option<String>,
    /// Only entries whose `tags` list contains this value.
    pub tag: Option<String>,
    /// Only entries whose `issues` list contains this number.
    pub issue: Option<u64>,
    /// Only entries with `date >= since` (lexicographic ISO-8601 compare).
    pub since: Option<String>,
    /// Only entries whose summary contains this substring (case-insensitive).
    pub match_text: Option<String>,
    /// Cap the result list to at most this many entries.
    pub limit: Option<usize>,
}

/// Result of [`changelog_validate`].
#[derive(Debug)]
pub struct ValidateReport {
    /// Number of entries checked.
    pub checked: usize,
    /// Human-readable error strings (with filename) for failing entries.
    pub errors: Vec<String>,
}

// ---------------------------------------------------------------------------
// changelog_add
// ---------------------------------------------------------------------------

/// Parameters for [`changelog_add`].
pub struct ChangelogAddParams {
    pub summary: String,
    pub nodes: Vec<String>,
    pub tags: Vec<String>,
    pub issues: Vec<u64>,
    pub body: Option<String>,
    /// Override the entry date (`YYYY-MM-DD`).  Defaults to today.
    pub date: Option<String>,
}

/// Intermediate value produced by the local/working-tree phase of a changelog
/// add, carrying everything the PR-landing phase needs.
///
/// Callers that want to narrow a write guard to the working-tree mutation can
/// call [`changelog_stage`] under the guard, drop the guard, then call
/// [`changelog_land`] lock-free.
#[derive(Debug, Clone)]
pub struct StagedChangelog {
    /// Feature branch created for this entry, e.g. `changelog/<stem>`.
    pub branch: String,
    /// Base branch the PR should merge into.
    pub base: String,
    /// PR title (the entry summary).
    pub summary: String,
    /// PR body (provided body, or falls back to summary).
    pub pr_body: String,
    /// Repo-relative path written, e.g. `changes/<filename>`.
    pub file: String,
}

/// Local/working-tree phase of [`changelog_add`].
///
/// Resolves the date and timestamp, builds and validates the entry, writes the
/// file to `changes/`, then checks out a new branch, commits, and pushes it.
/// Returns a [`StagedChangelog`] that [`changelog_land`] uses to open and merge
/// the PR.
///
/// This function mutates the working tree and must be called under any write
/// guard protecting `data_root`.
pub async fn changelog_stage(
    cfg: &Config,
    inv: &Inventory,
    git: &GitRepo,
    params: ChangelogAddParams,
) -> Result<StagedChangelog> {
    let ChangelogAddParams {
        summary,
        nodes,
        tags,
        issues,
        body,
        date,
    } = params;
    let summary = summary.as_str();
    // Step 1: resolve date and timestamp.
    let now = Local::now();
    let date_str = date.unwrap_or_else(|| now.format("%Y-%m-%d").to_string());
    let hms = now.format("%H%M%S").to_string();

    // Step 2: build and validate the entry.
    let entry = ChangelogEntry {
        date: date_str.clone(),
        summary: summary.to_string(),
        nodes,
        tags,
        issues,
        body: body.clone(),
    };
    validate::validate_entry(&entry, inv)?;

    // Step 3: derive slug and unique filename (do NOT write yet — git prep first
    // so a git failure does not leave an orphan file on disk).
    let slug = slug::derive_slug(summary);
    let changes_dir = cfg.changes_dir();
    std::fs::create_dir_all(&changes_dir)?;

    // Collect existing filenames for collision avoidance.
    let existing: HashSet<String> = collect_entry_filenames(&changes_dir);
    let filename = slug::unique_filename(&date_str, &hms, &slug, &existing);

    // Step 4: git prep — checkout base branch and pull BEFORE writing any file.
    let base = cfg.require_gitea()?.changelog_branch.clone();
    git.checkout(&base).await?;
    git.pull().await?;

    let stem = filename.strip_suffix(".md").unwrap_or(&filename);
    let branch = format!("changelog/{stem}");
    git.checkout_new_branch(&branch).await?;

    // Step 5: now that git is in the right state, write the entry file.
    let file_path = changes_dir.join(&filename);
    let content = frontmatter::render(&entry);
    std::fs::write(&file_path, &content)?;

    // Stage the new file using a relative path from the repo root.
    let rel_path = format!("changes/{filename}");
    git.add(&rel_path).await?;
    git.commit(&format!("changelog: {summary}")).await?;
    git.push(&branch).await?;

    let pr_body = body.as_deref().unwrap_or(summary).to_string();

    Ok(StagedChangelog {
        branch,
        base,
        summary: summary.to_string(),
        pr_body,
        file: format!("changes/{filename}"),
    })
}

/// Remote/PR-landing phase of [`changelog_add`].
///
/// Opens a PR for the already-pushed branch described by `staged`, merges it,
/// and returns the [`ChangelogAddResult`].  This function performs no
/// filesystem or git operations and does not require any lock on `data_root`.
pub async fn changelog_land(
    gitea: &dyn GiteaOps,
    staged: StagedChangelog,
) -> Result<ChangelogAddResult> {
    let pr = gitea
        .create_pr(
            &staged.branch,
            &staged.base,
            &staged.summary,
            &staged.pr_body,
        )
        .await?;
    gitea.merge_pr(pr.number, true).await?;

    Ok(ChangelogAddResult {
        file: staged.file,
        landed: true,
        via: "pr".to_string(),
        pr_number: Some(pr.number),
        url: Some(pr.url),
    })
}

/// Write a new changelog entry and land it via a Gitea PR.
///
/// This is a thin wrapper around [`changelog_stage`] (local working-tree
/// mutation) followed by [`changelog_land`] (lock-free Gitea PR round-trip).
/// Net behavior is identical to calling both phases in sequence.
///
/// Callers that need to scope a write lock to only the working-tree mutation
/// should call [`changelog_stage`] and [`changelog_land`] directly.
pub async fn changelog_add(
    cfg: &Config,
    inv: &Inventory,
    git: &GitRepo,
    gitea: &dyn GiteaOps,
    params: ChangelogAddParams,
) -> Result<ChangelogAddResult> {
    let staged = changelog_stage(cfg, inv, git, params).await?;
    changelog_land(gitea, staged).await
}

// ---------------------------------------------------------------------------
// changelog_list
// ---------------------------------------------------------------------------

/// List changelog entries with optional filtering, sorted newest-first.
///
/// Sort key: `(date, filename)` descending — matches the shell's `sort -t$TAB
/// -k1,1r -k2,2r` on `(date, filepath)`.
pub fn changelog_list(cfg: &Config, filter: &ChangelogFilter) -> Result<ChangelogListResult> {
    let changes_dir = cfg.changes_dir();

    // Enumerate all *.md files excluding README.md.
    let mut files: Vec<std::path::PathBuf> = if changes_dir.is_dir() {
        changes_dir
            .read_dir()?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.extension().and_then(|e| e.to_str()) == Some("md")
                    && p.file_name().and_then(|n| n.to_str()) != Some("README.md")
            })
            .collect()
    } else {
        vec![]
    };

    // Sort files by filename for stable ordering before we apply the final sort.
    files.sort();

    let mut summaries: Vec<(String, String, ChangelogEntrySummary)> = Vec::new();

    for path in &files {
        let filename = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };

        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => continue,
        };

        let entry = match frontmatter::parse(&content) {
            Ok(e) => e,
            Err(_) => continue,
        };

        // Apply filters.
        if let Some(ref node) = filter.node
            && !entry.nodes.contains(node)
        {
            continue;
        }
        if let Some(ref tag) = filter.tag
            && !entry.tags.contains(tag)
        {
            continue;
        }
        if let Some(issue) = filter.issue
            && !entry.issues.contains(&issue)
        {
            continue;
        }
        if let Some(ref since) = filter.since
            && entry.date.as_str() < since.as_str()
        {
            // Lexicographic ISO-8601 compare is correct for YYYY-MM-DD strings.
            continue;
        }
        if let Some(ref match_text) = filter.match_text
            && !entry
                .summary
                .to_lowercase()
                .contains(&match_text.to_lowercase())
        {
            continue;
        }

        let file_key = format!("changes/{filename}");
        let sort_date = entry.date.clone();
        let sort_file = filename.clone();

        summaries.push((
            sort_date,
            sort_file,
            ChangelogEntrySummary {
                file: file_key,
                date: entry.date,
                summary: entry.summary,
                nodes: entry.nodes,
                tags: entry.tags,
                issues: entry.issues,
            },
        ));
    }

    // Sort newest-first by (date desc, filename desc).
    summaries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    // Apply limit.
    if let Some(limit) = filter.limit {
        summaries.truncate(limit);
    }

    let entries: Vec<ChangelogEntrySummary> = summaries.into_iter().map(|(_, _, s)| s).collect();
    let count = entries.len();

    Ok(ChangelogListResult { count, entries })
}

// ---------------------------------------------------------------------------
// changelog_show
// ---------------------------------------------------------------------------

/// Print the raw content of a single changelog entry.
///
/// Lookup logic:
/// 1. If `<changes_dir>/<arg>.md` exists (with or without `.md` suffix) → read it.
/// 2. Else: collect entries whose filename (sans `.md`) contains `<arg>` as a
///    substring.
///    - Exactly 1 match → read it.
///    - 0 matches → `HlError::NotFound`.
///    - >1 matches → `HlError::Ambiguous` with candidate filenames.
pub fn changelog_show(cfg: &Config, slug_or_substr: &str) -> Result<String> {
    let changes_dir = cfg.changes_dir();

    if !changes_dir.is_dir() {
        return Err(HlError::NotFound {
            message: format!("changes/ directory not found at {:?}", changes_dir),
        });
    }

    // Normalise: strip a trailing ".md" from the argument for comparison.
    let query = slug_or_substr.strip_suffix(".md").unwrap_or(slug_or_substr);

    // Security: reject queries containing path separators or ".." components
    // to prevent traversal outside changes_dir (finding 2.12).
    if query.contains('/') || query.contains('\\') || query.split('/').any(|c| c == "..") {
        return Err(HlError::InvalidInput {
            message: format!(
                "changelog query contains disallowed path characters: '{slug_or_substr}'"
            ),
        });
    }

    // Direct lookup first.
    let direct = changes_dir.join(format!("{query}.md"));
    if direct.is_file() {
        return Ok(std::fs::read_to_string(direct)?);
    }

    // Substring search.
    let mut matches: Vec<std::path::PathBuf> = changes_dir
        .read_dir()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension().and_then(|e| e.to_str()) == Some("md")
                && p.file_name().and_then(|n| n.to_str()) != Some("README.md")
        })
        .filter(|p| {
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            stem.contains(query)
        })
        .collect();

    matches.sort();

    match matches.len() {
        0 => Err(HlError::NotFound {
            message: format!("no entry matching '{slug_or_substr}' in changes/"),
        }),
        1 => Ok(std::fs::read_to_string(&matches[0])?),
        _ => {
            let candidates: Vec<serde_json::Value> = matches
                .iter()
                .filter_map(|p| p.file_name().and_then(|n| n.to_str()).map(|s| s.into()))
                .collect();
            Err(HlError::Ambiguous {
                message: format!("'{slug_or_substr}' matches multiple entries"),
                candidates,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// changelog_validate
// ---------------------------------------------------------------------------

/// Parse and validate every entry in `changes/`.
///
/// Collects validation failures as human-readable strings (never returns `Err`
/// for individual entry validation failures — only for I/O errors).
pub fn changelog_validate(cfg: &Config, inv: &Inventory) -> Result<ValidateReport> {
    let changes_dir = cfg.changes_dir();

    let mut files: Vec<std::path::PathBuf> = if changes_dir.is_dir() {
        changes_dir
            .read_dir()?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.extension().and_then(|e| e.to_str()) == Some("md")
                    && p.file_name().and_then(|n| n.to_str()) != Some("README.md")
            })
            .collect()
    } else {
        vec![]
    };

    files.sort();

    let mut errors: Vec<String> = Vec::new();
    let mut checked = 0usize;

    for path in &files {
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("<unknown>")
            .to_string();

        checked += 1;

        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("{filename}: I/O error: {e}"));
                continue;
            }
        };

        let entry = match frontmatter::parse(&content) {
            Ok(e) => e,
            Err(e) => {
                errors.push(format!("{filename}: parse error: {e}"));
                continue;
            }
        };

        if let Err(e) = validate::validate_entry(&entry, inv) {
            errors.push(format!("{filename}: {e}"));
        }
    }

    Ok(ValidateReport { checked, errors })
}

// ---------------------------------------------------------------------------
// Private helpers
// ---------------------------------------------------------------------------

/// Collect all `*.md` filenames (basename only) from `dir`.
fn collect_entry_filenames(dir: &std::path::Path) -> HashSet<String> {
    if !dir.is_dir() {
        return HashSet::new();
    }
    dir.read_dir()
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| {
                    let name = e.file_name();
                    let s = name.to_string_lossy().into_owned();
                    if s.ends_with(".md") { Some(s) } else { None }
                })
                .collect()
        })
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gitea::MockGiteaClient;
    use tempfile::TempDir;

    // ── Inventory fixture ────────────────────────────────────────────────────

    const INV_YAML: &str = r#"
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
        Inventory::from_str(INV_YAML).expect("fixture must parse")
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /// Write a rendered entry to `<changes_dir>/<filename>`.
    fn write_entry(changes_dir: &std::path::Path, filename: &str, entry: &ChangelogEntry) {
        std::fs::create_dir_all(changes_dir).unwrap();
        let content = frontmatter::render(entry);
        std::fs::write(changes_dir.join(filename), content).unwrap();
    }

    fn entry(date: &str, summary: &str, nodes: Vec<&str>, tags: Vec<&str>) -> ChangelogEntry {
        ChangelogEntry {
            date: date.to_string(),
            summary: summary.to_string(),
            nodes: nodes.into_iter().map(|s| s.to_string()).collect(),
            tags: tags.into_iter().map(|s| s.to_string()).collect(),
            issues: vec![],
            body: None,
        }
    }

    // ── changelog_list tests ──────────────────────────────────────────────────

    #[test]
    fn list_empty_dir_returns_empty() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();
        let cfg = Config::with_data_root(tmp.path());
        let result = changelog_list(&cfg, &ChangelogFilter::default()).unwrap();
        assert_eq!(result.count, 0);
        assert!(result.entries.is_empty());
    }

    #[test]
    fn list_sorted_newest_first() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");

        write_entry(
            &changes,
            "2026-01-01-100000-old.md",
            &entry("2026-01-01", "Old entry", vec![], vec![]),
        );
        write_entry(
            &changes,
            "2026-06-06-100000-new.md",
            &entry("2026-06-06", "New entry", vec![], vec![]),
        );
        write_entry(
            &changes,
            "2026-03-15-100000-mid.md",
            &entry("2026-03-15", "Mid entry", vec![], vec![]),
        );

        let cfg = Config::with_data_root(tmp.path());
        let result = changelog_list(&cfg, &ChangelogFilter::default()).unwrap();

        assert_eq!(result.count, 3);
        assert_eq!(result.entries[0].date, "2026-06-06");
        assert_eq!(result.entries[1].date, "2026-03-15");
        assert_eq!(result.entries[2].date, "2026-01-01");
    }

    #[test]
    fn list_filter_by_node() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");

        write_entry(
            &changes,
            "2026-06-01-100000-a.md",
            &entry("2026-06-01", "Charlie entry", vec!["charlie"], vec![]),
        );
        write_entry(
            &changes,
            "2026-06-02-100000-b.md",
            &entry("2026-06-02", "Bravo entry", vec!["bravo"], vec![]),
        );

        let cfg = Config::with_data_root(tmp.path());
        let filter = ChangelogFilter {
            node: Some("charlie".to_string()),
            ..Default::default()
        };
        let result = changelog_list(&cfg, &filter).unwrap();
        assert_eq!(result.count, 1);
        assert_eq!(result.entries[0].summary, "Charlie entry");
    }

    #[test]
    fn list_filter_by_tag() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");

        write_entry(
            &changes,
            "2026-06-01-100000-a.md",
            &entry("2026-06-01", "Media entry", vec![], vec!["media"]),
        );
        write_entry(
            &changes,
            "2026-06-02-100000-b.md",
            &entry("2026-06-02", "Auth entry", vec![], vec!["auth"]),
        );

        let cfg = Config::with_data_root(tmp.path());
        let filter = ChangelogFilter {
            tag: Some("media".to_string()),
            ..Default::default()
        };
        let result = changelog_list(&cfg, &filter).unwrap();
        assert_eq!(result.count, 1);
        assert_eq!(result.entries[0].summary, "Media entry");
    }

    #[test]
    fn list_filter_by_issue() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");

        let mut e1 = entry("2026-06-01", "Issue 42 entry", vec![], vec![]);
        e1.issues = vec![42];
        let mut e2 = entry("2026-06-02", "Issue 99 entry", vec![], vec![]);
        e2.issues = vec![99];

        write_entry(&changes, "2026-06-01-100000-a.md", &e1);
        write_entry(&changes, "2026-06-02-100000-b.md", &e2);

        let cfg = Config::with_data_root(tmp.path());
        let filter = ChangelogFilter {
            issue: Some(42),
            ..Default::default()
        };
        let result = changelog_list(&cfg, &filter).unwrap();
        assert_eq!(result.count, 1);
        assert_eq!(result.entries[0].summary, "Issue 42 entry");
    }

    #[test]
    fn list_filter_by_since() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");

        write_entry(
            &changes,
            "2026-01-01-100000-a.md",
            &entry("2026-01-01", "Old", vec![], vec![]),
        );
        write_entry(
            &changes,
            "2026-06-06-100000-b.md",
            &entry("2026-06-06", "New", vec![], vec![]),
        );

        let cfg = Config::with_data_root(tmp.path());
        let filter = ChangelogFilter {
            since: Some("2026-06-01".to_string()),
            ..Default::default()
        };
        let result = changelog_list(&cfg, &filter).unwrap();
        assert_eq!(result.count, 1);
        assert_eq!(result.entries[0].summary, "New");
    }

    #[test]
    fn list_filter_match_text_case_insensitive() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");

        write_entry(
            &changes,
            "2026-06-01-100000-a.md",
            &entry("2026-06-01", "Add Jellyfin Service", vec![], vec![]),
        );
        write_entry(
            &changes,
            "2026-06-02-100000-b.md",
            &entry("2026-06-02", "Update Plex", vec![], vec![]),
        );

        let cfg = Config::with_data_root(tmp.path());
        let filter = ChangelogFilter {
            match_text: Some("jellyfin".to_string()),
            ..Default::default()
        };
        let result = changelog_list(&cfg, &filter).unwrap();
        assert_eq!(result.count, 1);
        assert_eq!(result.entries[0].summary, "Add Jellyfin Service");
    }

    #[test]
    fn list_limit_caps_results() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");

        for i in 1..=5u32 {
            let filename = format!("2026-06-{:02}-100000-entry.md", i);
            let e = entry(
                &format!("2026-06-{i:02}"),
                &format!("Entry {i}"),
                vec![],
                vec![],
            );
            write_entry(&changes, &filename, &e);
        }

        let cfg = Config::with_data_root(tmp.path());
        let filter = ChangelogFilter {
            limit: Some(2),
            ..Default::default()
        };
        let result = changelog_list(&cfg, &filter).unwrap();
        assert_eq!(result.count, 2);
    }

    // ── changelog_show tests ──────────────────────────────────────────────────

    #[test]
    fn show_direct_lookup_by_stem() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");
        let e = entry("2026-06-06", "Direct lookup", vec![], vec![]);
        write_entry(&changes, "2026-06-06-120000-direct-lookup.md", &e);

        let cfg = Config::with_data_root(tmp.path());
        let content = changelog_show(&cfg, "2026-06-06-120000-direct-lookup").unwrap();
        assert!(content.contains("Direct lookup"));
    }

    #[test]
    fn show_direct_lookup_with_md_suffix() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");
        let e = entry("2026-06-06", "With suffix", vec![], vec![]);
        write_entry(&changes, "2026-06-06-120000-with-suffix.md", &e);

        let cfg = Config::with_data_root(tmp.path());
        let content = changelog_show(&cfg, "2026-06-06-120000-with-suffix.md").unwrap();
        assert!(content.contains("With suffix"));
    }

    #[test]
    fn show_substring_match_single() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");
        let e = entry("2026-06-06", "Substring found", vec![], vec![]);
        write_entry(&changes, "2026-06-06-120000-substring-found.md", &e);

        let cfg = Config::with_data_root(tmp.path());
        let content = changelog_show(&cfg, "substring").unwrap();
        assert!(content.contains("Substring found"));
    }

    #[test]
    fn show_not_found_returns_error() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();
        let cfg = Config::with_data_root(tmp.path());
        let err = changelog_show(&cfg, "nonexistent").expect_err("should fail");
        assert!(
            matches!(err, HlError::NotFound { .. }),
            "expected NotFound, got: {err:?}"
        );
    }

    // ── changelog_show path-traversal security tests (finding 2.12) ──────────

    #[test]
    fn show_rejects_dotdot_slash_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        // Create the secrets file that traversal would reach.
        let secrets_dir = tmp.path().join("secrets");
        std::fs::create_dir_all(&secrets_dir).unwrap();
        std::fs::write(secrets_dir.join("token.md"), "supersecret").unwrap();
        // Create a valid changes/ dir so the function doesn't bail on dir-not-found.
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();

        let cfg = Config::with_data_root(tmp.path());
        let err =
            changelog_show(&cfg, "../secrets/token").expect_err("traversal query must return Err");
        assert!(
            matches!(err, HlError::InvalidInput { .. }),
            "expected InvalidInput, got: {err}"
        );
        // Verify the error message is descriptive.
        assert!(
            err.to_string().contains("disallowed path characters"),
            "error message should mention disallowed path characters: {err}"
        );
    }

    #[test]
    fn show_rejects_bare_dotdot() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();

        let cfg = Config::with_data_root(tmp.path());
        let err = changelog_show(&cfg, "..").expect_err("bare '..' query must return Err");
        assert!(
            matches!(err, HlError::InvalidInput { .. }),
            "expected InvalidInput, got: {err}"
        );
    }

    #[test]
    fn show_rejects_backslash_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();

        let cfg = Config::with_data_root(tmp.path());
        let err = changelog_show(&cfg, "..\\secrets\\token")
            .expect_err("backslash traversal must return Err");
        assert!(
            matches!(err, HlError::InvalidInput { .. }),
            "expected InvalidInput, got: {err}"
        );
    }

    #[test]
    fn show_rejects_slash_in_query() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();

        let cfg = Config::with_data_root(tmp.path());
        let err = changelog_show(&cfg, "subdir/entry").expect_err("query with '/' must return Err");
        assert!(
            matches!(err, HlError::InvalidInput { .. }),
            "expected InvalidInput, got: {err}"
        );
    }

    #[test]
    fn show_traversal_does_not_read_secrets_file() {
        // Belt-and-suspenders: even if the guard were somehow bypassed, verify
        // the error path is taken and the content "supersecret" is never returned.
        let tmp = tempfile::tempdir().unwrap();
        let secrets_dir = tmp.path().join("secrets");
        std::fs::create_dir_all(&secrets_dir).unwrap();
        std::fs::write(secrets_dir.join("token.md"), "supersecret").unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();

        let cfg = Config::with_data_root(tmp.path());
        match changelog_show(&cfg, "../secrets/token") {
            Err(_) => {} // expected
            Ok(content) => panic!("must not succeed; got content: {content}"),
        }
    }

    #[test]
    fn show_ambiguous_returns_error() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");
        write_entry(
            &changes,
            "2026-06-01-100000-jellyfin-add.md",
            &entry("2026-06-01", "Add Jellyfin", vec![], vec![]),
        );
        write_entry(
            &changes,
            "2026-06-02-100000-jellyfin-update.md",
            &entry("2026-06-02", "Update Jellyfin", vec![], vec![]),
        );

        let cfg = Config::with_data_root(tmp.path());
        let err = changelog_show(&cfg, "jellyfin").expect_err("should fail");
        assert!(
            matches!(err, HlError::Ambiguous { .. }),
            "expected Ambiguous, got: {err:?}"
        );
    }

    // ── changelog_validate tests ──────────────────────────────────────────────

    #[test]
    fn validate_clean_entries_no_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");
        let inv = make_inv();

        write_entry(
            &changes,
            "2026-06-01-100000-a.md",
            &entry("2026-06-01", "Good entry", vec!["charlie"], vec![]),
        );
        write_entry(
            &changes,
            "2026-06-02-100000-b.md",
            &entry("2026-06-02", "Another entry", vec![], vec![]),
        );

        let cfg = Config::with_data_root(tmp.path());
        let report = changelog_validate(&cfg, &inv).unwrap();
        assert_eq!(report.checked, 2);
        assert!(
            report.errors.is_empty(),
            "unexpected errors: {:?}",
            report.errors
        );
    }

    #[test]
    fn validate_bad_entry_collected_not_returned_as_err() {
        let tmp = tempfile::tempdir().unwrap();
        let changes = tmp.path().join("changes");
        let inv = make_inv();

        // Manually write a bad entry (unknown node).
        std::fs::create_dir_all(&changes).unwrap();
        let bad_content = "---\ndate: \"2026-06-06\"\nsummary: \"Bad\"\nnodes: [\"bogus\"]\n---\n";
        std::fs::write(changes.join("2026-06-06-120000-bad.md"), bad_content).unwrap();

        let cfg = Config::with_data_root(tmp.path());
        let report = changelog_validate(&cfg, &inv).unwrap(); // note: Ok, not Err
        assert_eq!(report.checked, 1);
        assert_eq!(report.errors.len(), 1);
        assert!(report.errors[0].contains("bogus"));
    }

    #[test]
    fn validate_empty_dir_reports_zero() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();
        let inv = make_inv();
        let cfg = Config::with_data_root(tmp.path());
        let report = changelog_validate(&cfg, &inv).unwrap();
        assert_eq!(report.checked, 0);
        assert!(report.errors.is_empty());
    }

    // ── changelog_add end-to-end test ─────────────────────────────────────────
    //
    // We set up a bare remote and a working clone so that git push works.
    // MockGiteaClient handles the PR.  The test asserts: file exists on disk,
    // was committed to git, and the result has landed:true, via:"pr",
    // pr_number:Some(1).

    fn git_sync(dir: &std::path::Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git command failed to spawn");
        assert!(status.success(), "git {args:?} exited non-zero in {dir:?}");
    }

    fn setup_git_repo(tmp: &TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
        let bare = tmp.path().join("bare.git");
        let work = tmp.path().join("work");

        // Init bare remote.
        std::fs::create_dir_all(&bare).unwrap();
        git_sync(&bare, &["init", "--bare"]);

        // Clone from bare into work.
        git_sync(tmp.path(), &["clone", bare.to_str().unwrap(), "work"]);
        git_sync(&work, &["config", "user.email", "test@example.com"]);
        git_sync(&work, &["config", "user.name", "Test User"]);

        // Create an initial commit on master so the branch exists in the remote.
        std::fs::create_dir_all(work.join("changes")).unwrap();
        std::fs::write(work.join("README.md"), "hello").unwrap();
        git_sync(&work, &["add", "README.md"]);
        git_sync(&work, &["commit", "-m", "init"]);
        git_sync(&work, &["push", "-u", "origin", "master"]);

        (bare, work)
    }

    #[tokio::test]
    async fn changelog_add_end_to_end_with_push() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, work) = setup_git_repo(&tmp);

        // Config points at the working clone (data_root = work dir).
        // We need Gitea config for require_gitea() to pass.
        let mut cfg = Config::with_data_root(&work);
        cfg.gitea = Some(crate::gitea::GiteaConfig {
            base_url: "https://git.example.com".to_string(),
            owner: "owner".to_string(),
            repo: "repo".to_string(),
            token: "tok".to_string(),
            changelog_branch: "master".to_string(),
        });

        let inv = make_inv();
        let git = GitRepo::new(&work);
        let gitea = MockGiteaClient::new();

        let result = changelog_add(
            &cfg,
            &inv,
            &git,
            &gitea,
            ChangelogAddParams {
                summary: "Add Jellyfin to charlie".to_string(),
                nodes: vec!["charlie".to_string()],
                tags: vec!["media".to_string()],
                issues: vec![42],
                body: Some("Detailed body.".to_string()),
                date: None,
            },
        )
        .await
        .expect("changelog_add should succeed");

        // Assert result fields.
        assert!(result.landed, "should be landed");
        assert_eq!(result.via, "pr");
        assert_eq!(result.pr_number, Some(1));
        assert!(result.url.is_some());
        assert!(result.file.starts_with("changes/"), "file: {}", result.file);

        // Assert the file actually exists in the work dir.
        let file_path = work.join(&result.file);
        assert!(file_path.exists(), "file should exist: {file_path:?}");

        // Assert file content round-trips correctly.
        let content = std::fs::read_to_string(&file_path).unwrap();
        let parsed = frontmatter::parse(&content).expect("should parse");
        assert_eq!(parsed.summary, "Add Jellyfin to charlie");
        assert_eq!(parsed.nodes, vec!["charlie"]);
        assert_eq!(parsed.tags, vec!["media"]);
        assert_eq!(parsed.issues, vec![42]);

        // Assert MockGiteaClient recorded the expected calls.
        let calls = gitea.recorded_calls();
        assert_eq!(calls.len(), 2, "expected create_pr + merge_pr: {calls:?}");
        assert!(
            calls[0].starts_with("create_pr"),
            "first call: {}",
            calls[0]
        );
        assert!(
            calls[1].starts_with("merge_pr"),
            "second call: {}",
            calls[1]
        );
    }
}
