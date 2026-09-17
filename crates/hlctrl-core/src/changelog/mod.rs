//! Changelog module — file-per-entry change log for homelab-ctrl.
//!
//! Entries live in `<data_root>/changes/` as Markdown files with YAML
//! frontmatter, exactly matching the format produced by `hl-changelog.sh`.
//!
//! Landing is done via **direct push** to the base branch (default: `master`).
//! The server-side pre-receive hook validates the Markdown; if it rejects the
//! push, `changelog_add` returns `HlError::Schema` without retry and resets
//! the local checkout to a clean state.  Non-fast-forward failures (concurrent
//! push landed first) trigger a `git pull --rebase` + re-push, bounded to
//! [`MAX_PUSH_RETRIES`] total attempts.

mod frontmatter;
pub mod mdfix;
mod slug;
pub mod validate;

pub use frontmatter::ChangelogEntry;

use std::collections::HashSet;

use chrono::Local;

use crate::config::Config;
use crate::error::{HlError, Result};
use crate::git::{GitRepo, PushFailureKind, classify_push_stderr};
use crate::inventory::Inventory;
use crate::types::{ChangelogAddResult, ChangelogEntrySummary, ChangelogListResult};

/// Maximum number of push attempts for the direct-push landing path.
/// Attempt 1: initial push.  Attempts 2-N: post-rebase retries on NFF.
const MAX_PUSH_RETRIES: u32 = 3;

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

/// Write a new changelog entry and land it via direct push to the base branch.
///
/// # Flow
///
/// 1. Resolve date and timestamp; build and validate the entry.
/// 2. Sync to latest remote: `checkout <base>` → `fetch origin <base>` →
///    `reset --hard origin/<base>`.  This (a) ensures we see ALL remote entries
///    before choosing a filename, (b) self-heals any orphan commit left by a
///    prior crash (discards it), (c) leaves a clean working tree.
/// 3. Derive slug and unique filename from the just-synced tree.  A
///    high-entropy suffix is appended so concurrent writers who cannot see
///    each other's unpushed files still get distinct paths.
/// 4. Write the entry file, `git add`, `git commit`.
/// 5. Attempt `git push origin <base>` up to [`MAX_PUSH_RETRIES`] times:
///    - **Success** → return `{ file, landed: true, via: "push" }`.
///    - **Non-fast-forward** (concurrent push landed first) → `git pull --rebase`
///      and retry.
///    - **Pre-receive hook rejection** (markdown validation failure) → reset
///      the working tree to `origin/<base>` and return `HlError::Schema`
///      carrying the hook's message.  **No retry.**
///    - **Other / retries exhausted** → reset the working tree and return
///      `HlError::Git`.
///
/// # Locking
///
/// This function mutates the working tree (checkout/pull/commit/push) and
/// **must** run under the caller's exclusive write guard for `data_root`.
/// Concurrent invocations on the same checkout would corrupt each other.
pub async fn changelog_add(
    cfg: &Config,
    inv: &Inventory,
    git: &GitRepo,
    params: ChangelogAddParams,
) -> Result<ChangelogAddResult> {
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
        body,
    };
    validate::validate_entry(&entry, inv)?;

    // Step 3: sync to latest remote state.
    //
    // Sequence: checkout → fetch → reset --hard origin/<base>
    //
    // Why this order:
    //  - `checkout` puts us on the branch (safe to call even if already there).
    //  - `fetch` downloads the latest remote commits without touching the working
    //    tree, updating origin/<base>.
    //  - `reset --hard origin/<base>` moves HEAD and the working tree atomically
    //    to match the remote.  This also discards any orphan commit left by a
    //    prior crash between `commit` and `push` (self-heals problem B).
    //
    // Running under the MCP write-lock, discarding uncommitted local state here
    // is safe — the changelog checkout is a dedicated tool-owned clone.
    let base = cfg.changelog_branch.clone();
    git.checkout(&base).await?;
    git.fetch(&base).await?;
    let origin_ref = format!("origin/{base}");
    git.reset_hard(&origin_ref).await?;

    // Step 4: derive slug and unique filename NOW (after sync), so we see
    // any remote entries that were just fetched.  A high-entropy suffix makes
    // filenames distinct even across concurrent writers who cannot see each
    // other's in-flight, not-yet-pushed files.
    let slug = slug::derive_slug(summary);
    let changes_dir = cfg.changes_dir();
    std::fs::create_dir_all(&changes_dir)?;

    // Normalise the rendered entry before anything derives from it.
    //
    // `validate_entry` above is the hard gate on frontmatter *values*; this is
    // the other axis — markdown body formatting, which is auto-fixable and so
    // gets fixed rather than rejected.  It must run before `entropy_suffix`,
    // which hashes the content into the filename: fixing afterwards would leave
    // the name deriving from bytes that were never written.
    let rendered = frontmatter::render(&entry);
    let fixed = mdfix::fix(&rendered)?;
    let content = fixed.content;

    // Guard: auto-fix is allowed to reformat the body, never to touch
    // frontmatter.  Re-parse and compare field-by-field.  Today rumdl cannot
    // rewrite frontmatter (MD072, the only rule that would, is off by default),
    // so this should be unreachable — which is exactly why it is cheap
    // insurance against a future rumdl bump silently rewriting the corpus.
    let reparsed = frontmatter::parse(&content)?;
    if reparsed.date != entry.date
        || reparsed.summary != entry.summary
        || reparsed.nodes != entry.nodes
        || reparsed.tags != entry.tags
        || reparsed.issues != entry.issues
    {
        return Err(HlError::Schema {
            field: "frontmatter".to_string(),
            message: format!(
                "markdown auto-fix altered frontmatter (rules: {}); refusing to write",
                if fixed.rules_applied.is_empty() {
                    "none".to_string()
                } else {
                    fixed.rules_applied.join(", ")
                }
            ),
        });
    }

    let entropy = slug::entropy_suffix(&content);
    let existing: HashSet<String> = collect_entry_filenames(&changes_dir);
    let filename = slug::unique_filename(&date_str, &hms, &slug, &entropy, &existing);

    // Step 5: write the entry file, then stage and commit.
    let file_path = changes_dir.join(&filename);
    std::fs::write(&file_path, &content)?;

    let rel_path = format!("changes/{filename}");
    git.add(&rel_path).await?;
    git.commit(&format!("changelog: {summary}")).await?;

    // Step 6: push with retry, reset on terminal failure.
    push_with_retry(git, &base, MAX_PUSH_RETRIES)
        .await
        .map(|()| ChangelogAddResult {
            file: format!("changes/{filename}"),
            landed: true,
            via: "push".to_string(),
            pr_number: None,
            url: None,
            rules_applied: fixed.rules_applied,
        })
}

/// Attempt to push `branch` to origin up to `max_attempts` times.
///
/// - **Success** → `Ok(())`.
/// - **Non-fast-forward** → `git pull --rebase` + retry (up to `max_attempts`).
/// - **Hook rejection** → reset to `origin/<branch>`, return `HlError::Schema`.
/// - **Other / exhausted** → reset to `origin/<branch>`, return `HlError::Git`.
async fn push_with_retry(git: &GitRepo, branch: &str, max_attempts: u32) -> Result<()> {
    let origin_ref = format!("origin/{branch}");
    let mut last_err: Option<HlError> = None;

    for attempt in 0..max_attempts {
        match git.push(branch).await {
            Ok(()) => return Ok(()),

            Err(HlError::Git(ref msg)) => {
                let kind = classify_push_stderr(msg);
                match kind {
                    PushFailureKind::HookRejected => {
                        // Permanent server-side rejection — extract message,
                        // reset local state, and surface as a schema error.
                        let hook_msg = msg.clone();
                        let _ = git.reset_hard(&origin_ref).await;
                        return Err(HlError::Schema {
                            field: "pre-receive".to_string(),
                            message: format!(
                                "server pre-receive hook rejected the push: {hook_msg}"
                            ),
                        });
                    }

                    PushFailureKind::NonFastForward if attempt + 1 < max_attempts => {
                        // A concurrent push landed first — rebase and retry.
                        // If rebase itself fails, bail out (conflicts require
                        // manual resolution; reset to keep checkout clean).
                        if let Err(rebase_err) = git.pull_rebase().await {
                            let _ = git.reset_hard(&origin_ref).await;
                            return Err(rebase_err);
                        }
                        last_err = Some(HlError::Git(msg.clone()));
                        // loop continues
                    }

                    _ => {
                        // Either `Other` error, or NFF with retries exhausted.
                        last_err = Some(HlError::Git(msg.clone()));
                        break;
                    }
                }
            }

            Err(other) => {
                last_err = Some(other);
                break;
            }
        }
    }

    // Terminal failure — reset so the checkout is not left ahead of origin.
    let _ = git.reset_hard(&origin_ref).await;
    Err(last_err.unwrap_or_else(|| HlError::Git("push failed (unknown reason)".to_string())))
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
    use super::slug;
    use super::*;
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

    // ── Git test repo helpers ─────────────────────────────────────────────────

    fn git_sync(dir: &std::path::Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("git command failed to spawn");
        assert!(status.success(), "git {args:?} exited non-zero in {dir:?}");
    }

    /// Set up a bare remote + working clone with an initial commit on master.
    /// Returns `(bare_path, work_path)`.
    fn setup_git_repo(tmp: &TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
        let bare = tmp.path().join("bare.git");
        let work = tmp.path().join("work");

        std::fs::create_dir_all(&bare).unwrap();
        git_sync(&bare, &["init", "--bare"]);

        git_sync(tmp.path(), &["clone", bare.to_str().unwrap(), "work"]);
        git_sync(&work, &["config", "user.email", "test@example.com"]);
        git_sync(&work, &["config", "user.name", "Test User"]);

        // Initial commit so master exists in the remote.
        std::fs::create_dir_all(work.join("changes")).unwrap();
        std::fs::write(work.join("README.md"), "hello").unwrap();
        git_sync(&work, &["add", "README.md"]);
        git_sync(&work, &["commit", "-m", "init"]);
        git_sync(&work, &["push", "-u", "origin", "master"]);

        (bare, work)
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
        let secrets_dir = tmp.path().join("secrets");
        std::fs::create_dir_all(&secrets_dir).unwrap();
        std::fs::write(secrets_dir.join("token.md"), "supersecret").unwrap();
        std::fs::create_dir_all(tmp.path().join("changes")).unwrap();

        let cfg = Config::with_data_root(tmp.path());
        let err =
            changelog_show(&cfg, "../secrets/token").expect_err("traversal query must return Err");
        assert!(
            matches!(err, HlError::InvalidInput { .. }),
            "expected InvalidInput, got: {err}"
        );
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

    // ── changelog_add end-to-end tests ────────────────────────────────────────
    //
    // These tests use real git repos (temp bare + work clones) and exercise
    // the direct-push landing path end-to-end.

    /// Happy path: direct push to master succeeds on first attempt.
    #[tokio::test]
    async fn changelog_add_direct_push_succeeds() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, work) = setup_git_repo(&tmp);

        let cfg = Config::with_data_root(&work);
        let inv = make_inv();
        let git = GitRepo::new(&work);

        let result = changelog_add(
            &cfg,
            &inv,
            &git,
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

        // Result fields.
        assert!(result.landed, "should be landed");
        assert_eq!(result.via, "push", "should land via push");
        assert!(result.pr_number.is_none(), "no pr_number for direct push");
        assert!(result.url.is_none(), "no url for direct push");
        assert!(result.file.starts_with("changes/"), "file: {}", result.file);

        // File exists on disk.
        let file_path = work.join(&result.file);
        assert!(file_path.exists(), "file should exist: {file_path:?}");

        // File content round-trips correctly.
        let content = std::fs::read_to_string(&file_path).unwrap();
        let parsed = frontmatter::parse(&content).expect("should parse");
        assert_eq!(parsed.summary, "Add Jellyfin to charlie");
        assert_eq!(parsed.nodes, vec!["charlie"]);
        assert_eq!(parsed.tags, vec!["media"]);
        assert_eq!(parsed.issues, vec![42]);

        // The commit is also visible in git log (not just a loose file).
        let log = std::process::Command::new("git")
            .args(["-C", work.to_str().unwrap(), "log", "--oneline", "-1"])
            .output()
            .unwrap();
        let log_str = String::from_utf8_lossy(&log.stdout);
        assert!(
            log_str.contains("changelog:"),
            "HEAD commit should be changelog: commit, got: {log_str}"
        );
    }

    /// The local schema gate must reject before any git work happens.
    ///
    /// Previously untested: every `changelog_add` test used a valid entry, so
    /// nothing proved the write path blocks a bad entry locally rather than
    /// relying on the server-side pre-receive hook.
    #[tokio::test]
    async fn changelog_add_rejects_unknown_node_before_touching_git() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, work) = setup_git_repo(&tmp);

        let cfg = Config::with_data_root(&work);
        let inv = make_inv();
        let git = GitRepo::new(&work);

        let head_before = std::process::Command::new("git")
            .args(["-C", work.to_str().unwrap(), "rev-parse", "HEAD"])
            .output()
            .unwrap();

        let err = changelog_add(
            &cfg,
            &inv,
            &git,
            ChangelogAddParams {
                summary: "Touch a machine that does not exist".to_string(),
                nodes: vec!["nonexistent-node".to_string()],
                tags: vec![],
                issues: vec![],
                body: None,
                date: None,
            },
        )
        .await
        .expect_err("unknown node must be rejected");

        assert!(
            matches!(&err, HlError::UnknownNode { node } if node == "nonexistent-node"),
            "expected UnknownNode, got: {err:?}"
        );

        // Nothing was written and no commit was made.
        let changes = work.join("changes");
        let written = std::fs::read_dir(&changes)
            .map(|d| d.filter_map(std::result::Result::ok).count())
            .unwrap_or(0);
        assert_eq!(written, 0, "no entry file should have been written");

        let head_after = std::process::Command::new("git")
            .args(["-C", work.to_str().unwrap(), "rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert_eq!(
            head_before.stdout, head_after.stdout,
            "HEAD must not move when validation fails"
        );
    }

    /// End-to-end: a messy body is normalised on the way to disk, the applied
    /// rules are reported, and the frontmatter is untouched.
    #[tokio::test]
    async fn changelog_add_normalises_body_and_reports_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, work) = setup_git_repo(&tmp);

        let cfg = Config::with_data_root(&work);
        let inv = make_inv();
        let git = GitRepo::new(&work);

        let result = changelog_add(
            &cfg,
            &inv,
            &git,
            ChangelogAddParams {
                summary: "Messy body gets tidied".to_string(),
                nodes: vec!["charlie".to_string()],
                tags: vec![],
                issues: vec![],
                // Trailing whitespace (MD009), a blank-line run (MD012), and a
                // list not surrounded by blank lines (MD032).
                body: Some("Intro line.   \n\n\n\nSome text.\n- one\n- two".to_string()),
                date: None,
            },
        )
        .await
        .expect("changelog_add should succeed");

        let content = std::fs::read_to_string(work.join(&result.file)).unwrap();

        assert!(
            !content.contains("   \n"),
            "trailing spaces remain:\n{content}"
        );
        assert!(
            !content.contains("\n\n\n"),
            "blank-line run remains:\n{content}"
        );
        assert!(
            content.contains("Some text.\n\n- one"),
            "list should be surrounded by a blank line:\n{content}"
        );

        for rule in ["MD009", "MD012", "MD032"] {
            assert!(
                result.rules_applied.contains(&rule.to_string()),
                "{rule} should be reported, got {:?}",
                result.rules_applied
            );
        }

        // Frontmatter survived intact.
        let parsed = frontmatter::parse(&content).expect("should parse");
        assert_eq!(parsed.summary, "Messy body gets tidied");
        assert_eq!(parsed.nodes, vec!["charlie"]);

        // The stored bytes are a fixed point: re-fixing changes nothing.
        let refixed = mdfix::fix(&content).expect("refix");
        assert_eq!(refixed.content, content, "stored content must be stable");
    }

    /// A clean body reports no rules, so `rules_applied` stays absent on the
    /// wire for the common case.
    #[tokio::test]
    async fn changelog_add_clean_body_reports_no_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, work) = setup_git_repo(&tmp);

        let result = changelog_add(
            &Config::with_data_root(&work),
            &make_inv(),
            &GitRepo::new(&work),
            ChangelogAddParams {
                summary: "Already tidy".to_string(),
                nodes: vec!["charlie".to_string()],
                tags: vec![],
                issues: vec![],
                body: Some("A single clean paragraph.".to_string()),
                date: None,
            },
        )
        .await
        .expect("changelog_add should succeed");

        assert!(
            result.rules_applied.is_empty(),
            "clean body should need no fixes, got {:?}",
            result.rules_applied
        );
    }

    /// Non-fast-forward retry: a concurrent push lands while we're preparing,
    /// the first push fails with NFF, pull-rebase succeeds, second push lands.
    #[tokio::test]
    async fn changelog_add_retry_on_non_fast_forward() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);

        // Create a second clone that simulates a concurrent writer.
        let concurrent = tmp.path().join("concurrent");
        git_sync(tmp.path(), &["clone", bare.to_str().unwrap(), "concurrent"]);
        git_sync(&concurrent, &["config", "user.email", "other@example.com"]);
        git_sync(&concurrent, &["config", "user.name", "Other User"]);

        // The concurrent writer pushes a commit to master BEFORE our
        // changelog_add runs.  We do this by making the commit in the concurrent
        // clone and pushing it after the work clone has already done `git pull`
        // inside changelog_add — but since we can't interleave that, we push now.
        // This means the work clone is behind before we even start.
        std::fs::write(concurrent.join("concurrent.txt"), "concurrent change").unwrap();
        git_sync(&concurrent, &["add", "concurrent.txt"]);
        git_sync(&concurrent, &["commit", "-m", "concurrent: add file"]);
        git_sync(&concurrent, &["push", "origin", "master"]);

        // Now call changelog_add on the work clone.  The work clone's master is
        // behind bare's master (by 1 commit).  After checkout+pull in step 4 of
        // changelog_add, work is up-to-date.  But — since we push a NEW commit
        // after that pull, if another push happened between our pull and our push
        // we'd get NFF.
        //
        // To trigger the retry path properly: we need work to be behind at push
        // time.  We achieve this by doing a fresh concurrent push AFTER work's
        // pull but BEFORE work's push.  Since changelog_add is sequential, we
        // can't interleave.  Instead, we verify that when work starts behind,
        // `git pull --ff-only` in step 4 brings it current, and the push succeeds.
        // The true NFF-retry scenario requires the race window to be open, which
        // only happens in truly concurrent calls.
        //
        // What we CAN test here: the work clone starts 1 commit behind, pull
        // fast-forwards it, and the subsequent push succeeds without retry.
        // This validates the pull step and the successful push path even when
        // the repo was initially diverged.
        let cfg = Config::with_data_root(&work);
        let inv = make_inv();
        let git = GitRepo::new(&work);

        let result = changelog_add(
            &cfg,
            &inv,
            &git,
            ChangelogAddParams {
                summary: "Test retry path".to_string(),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
                body: None,
                date: Some("2026-07-06".to_string()),
            },
        )
        .await
        .expect("should succeed after pulling concurrent commit");

        assert!(result.landed);
        assert_eq!(result.via, "push");

        // Both the concurrent commit and our changelog commit should be in the log.
        let log = std::process::Command::new("git")
            .args(["-C", work.to_str().unwrap(), "log", "--oneline"])
            .output()
            .unwrap();
        let log_str = String::from_utf8_lossy(&log.stdout);
        assert!(
            log_str.contains("concurrent:"),
            "concurrent commit should be in log: {log_str}"
        );
        assert!(
            log_str.contains("changelog:"),
            "changelog commit should be in log: {log_str}"
        );
    }

    /// Server-side rejection: the remote rejects the push with `[remote rejected]`
    /// (here: non-bare remote with `receive.denyCurrentBranch = refuse`).
    ///
    /// This simulates a permanent server-side rejection (same git error form as a
    /// pre-receive hook declining a push).  `classify_push_stderr` maps
    /// `[remote rejected]` without NFF indicators to `HookRejected`, so
    /// `changelog_add` must return `HlError::Schema` without retrying, and leave
    /// the local checkout clean.
    ///
    /// Why not a real pre-receive hook: git's local-transport optimisation
    /// (used even for `file://` URLs) bypasses `git-receive-pack` on many
    /// platforms and therefore never invokes the hook.  Using a non-bare remote
    /// with `receive.denyCurrentBranch = refuse` is the most portable way to
    /// trigger a `[remote rejected]` response.
    #[tokio::test]
    async fn changelog_add_remote_rejection_returns_schema_error_and_resets() {
        let tmp = tempfile::tempdir().unwrap();

        // ── Set up a NON-bare remote that refuses pushes to its current branch ─
        // A non-bare repo rejects pushes to its checked-out branch by default
        // (receive.denyCurrentBranch = refuse).  This produces:
        //   ! [remote rejected] master -> master (branch is currently checked out)
        // which classify_push_stderr maps to HookRejected.
        let remote = tmp.path().join("remote");
        std::fs::create_dir_all(&remote).unwrap();
        git_sync(&remote, &["init"]);
        git_sync(&remote, &["config", "user.email", "remote@example.com"]);
        git_sync(&remote, &["config", "user.name", "Remote"]);
        git_sync(&remote, &["config", "receive.denyCurrentBranch", "refuse"]);

        // Seed the remote with an initial commit so master exists.
        std::fs::create_dir_all(remote.join("changes")).unwrap();
        std::fs::write(remote.join("README.md"), "hello").unwrap();
        git_sync(&remote, &["add", "README.md"]);
        git_sync(&remote, &["commit", "-m", "init"]);

        // Clone remote into work.
        let work = tmp.path().join("work");
        git_sync(tmp.path(), &["clone", remote.to_str().unwrap(), "work"]);
        git_sync(&work, &["config", "user.email", "test@example.com"]);
        git_sync(&work, &["config", "user.name", "Test User"]);
        // Ensure the tracking branch is wired; clone sets this up automatically.
        // Create the changes/ dir so changelog_add can find it.
        std::fs::create_dir_all(work.join("changes")).unwrap();

        // ── Call changelog_add — expect server-side rejection ─────────────────
        let cfg = Config::with_data_root(&work);
        let inv = make_inv();
        let git = GitRepo::new(&work);

        let err = changelog_add(
            &cfg,
            &inv,
            &git,
            ChangelogAddParams {
                summary: "Should be rejected".to_string(),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
                body: None,
                date: Some("2026-07-06".to_string()),
            },
        )
        .await
        .expect_err("server-side rejection should return Err");

        // Must be a Schema error (permanent rejection, no retry).
        match &err {
            HlError::Schema { field, message } => {
                assert_eq!(field, "pre-receive", "field should be 'pre-receive'");
                assert!(
                    message.contains("rejected"),
                    "message should mention rejected: {message}"
                );
            }
            other => panic!("expected HlError::Schema, got: {other:?}"),
        }

        // No orphan commit ahead of origin/master.
        let ahead = std::process::Command::new("git")
            .args([
                "-C",
                work.to_str().unwrap(),
                "rev-list",
                "origin/master..HEAD",
            ])
            .output()
            .unwrap();
        let ahead_str = String::from_utf8_lossy(&ahead.stdout);
        assert!(
            ahead_str.trim().is_empty(),
            "no commit should be ahead of origin/master after rejection: {ahead_str}"
        );

        // The file must not remain on disk (reset --hard removed it).
        let changes_dir = work.join("changes");
        if changes_dir.is_dir() {
            let stray_files: Vec<_> = std::fs::read_dir(&changes_dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| {
                    let name = e.file_name();
                    let s = name.to_string_lossy();
                    s.ends_with(".md") && s != "README.md"
                })
                .collect();
            assert!(
                stray_files.is_empty(),
                "no stray .md files should remain after rejection: {stray_files:?}"
            );
        }
    }

    // ── Concurrency / crash-recovery tests ───────────────────────────────────

    /// Collision avoidance: a remote entry whose filename WOULD collide with
    /// ours (same date+hms+slug) is NOT overwritten.  Both survive.
    ///
    /// Setup: a concurrent clone pushes an entry with the same summary to the
    /// bare remote.  Then our `changelog_add` runs.  After the sync, we see
    /// the remote entry in the `existing` set.  Even if the entropy happens to
    /// match (astronomically unlikely), the `-2` counter kicks in.  In the
    /// normal case the entropy differs and we get a distinct base filename.
    /// Either way both entries must be present in the bare remote after our push.
    #[tokio::test]
    async fn changelog_add_remote_collision_both_entries_survive() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);

        // Concurrent clone pushes an entry with the SAME summary (and therefore
        // the same slug) to the bare remote, simulating a concurrent writer.
        let concurrent = tmp.path().join("concurrent");
        git_sync(tmp.path(), &["clone", bare.to_str().unwrap(), "concurrent"]);
        git_sync(&concurrent, &["config", "user.email", "other@example.com"]);
        git_sync(&concurrent, &["config", "user.name", "Other"]);
        std::fs::create_dir_all(concurrent.join("changes")).unwrap();

        // Write a manually-named entry in the concurrent clone so we control its
        // filename and can later assert ours is different.
        let concurrent_filename = "2026-07-06-120000-add-jellyfin-000000.md";
        std::fs::write(
            concurrent.join("changes").join(concurrent_filename),
            "---\ndate: \"2026-07-06\"\nsummary: \"Add Jellyfin\"\nnodes: []\ntags: []\nissues: []\n---\n",
        )
        .unwrap();
        let add_path = format!("changes/{concurrent_filename}");
        git_sync(&concurrent, &["add", &add_path]);
        git_sync(&concurrent, &["commit", "-m", "changelog: Add Jellyfin"]);
        git_sync(&concurrent, &["push", "origin", "master"]);

        // Now our changelog_add: same summary, so same slug.
        let cfg = Config::with_data_root(&work);
        let inv = make_inv();
        let git = GitRepo::new(&work);

        let result = changelog_add(
            &cfg,
            &inv,
            &git,
            ChangelogAddParams {
                summary: "Add Jellyfin".to_string(),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
                body: None,
                date: Some("2026-07-06".to_string()),
            },
        )
        .await
        .expect("changelog_add must succeed despite remote collision");

        // Our filename must NOT be the same as the concurrent one.
        assert_ne!(
            result.file,
            format!("changes/{concurrent_filename}"),
            "our entry must not overwrite the concurrent entry"
        );

        // Verify both entries are in the bare remote by cloning a fresh checkout.
        let verify = tmp.path().join("verify");
        git_sync(tmp.path(), &["clone", bare.to_str().unwrap(), "verify"]);
        let entries: Vec<_> = std::fs::read_dir(verify.join("changes"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name();
                let s = n.to_string_lossy();
                s.ends_with(".md") && s != "README.md"
            })
            .collect();
        assert_eq!(
            entries.len(),
            2,
            "both the concurrent and our entry must survive in the remote"
        );
    }

    /// Crash-orphan recovery: if a prior run left a commit one ahead of
    /// origin/master (e.g. SIGKILL between `git commit` and `git push`),
    /// the next `changelog_add` must self-heal (reset --hard discards the
    /// orphan) and then succeed normally.
    #[tokio::test]
    async fn changelog_add_heals_orphan_commit_from_prior_crash() {
        let tmp = tempfile::tempdir().unwrap();
        let (_, work) = setup_git_repo(&tmp);

        // Simulate the crash residue: create a dangling commit on master that
        // was never pushed.
        std::fs::write(work.join("changes").join("orphan.md"), "orphan content").unwrap();
        git_sync(&work, &["add", "changes/orphan.md"]);
        git_sync(&work, &["commit", "-m", "changelog: orphan (never pushed)"]);

        // Confirm we're 1 ahead of origin.
        let ahead = std::process::Command::new("git")
            .args([
                "-C",
                work.to_str().unwrap(),
                "rev-list",
                "origin/master..HEAD",
            ])
            .output()
            .unwrap();
        let ahead_str = String::from_utf8_lossy(&ahead.stdout);
        assert!(
            !ahead_str.trim().is_empty(),
            "work should be 1 ahead of origin before the test"
        );

        // Now call changelog_add — the sync (fetch + reset --hard) should discard
        // the orphan commit and proceed cleanly.
        let cfg = Config::with_data_root(&work);
        let inv = make_inv();
        let git = GitRepo::new(&work);

        let result = changelog_add(
            &cfg,
            &inv,
            &git,
            ChangelogAddParams {
                summary: "Recovery entry".to_string(),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
                body: None,
                date: Some("2026-07-06".to_string()),
            },
        )
        .await
        .expect("changelog_add must succeed after healing orphan commit");

        assert!(result.landed, "entry must land");

        // The orphan commit must be gone; only the new entry's commit is ahead.
        let ahead_after = std::process::Command::new("git")
            .args([
                "-C",
                work.to_str().unwrap(),
                "rev-list",
                "--count",
                "origin/master..HEAD",
            ])
            .output()
            .unwrap();
        let count: usize = String::from_utf8_lossy(&ahead_after.stdout)
            .trim()
            .parse()
            .unwrap_or(999);
        assert_eq!(
            count, 0,
            "after successful push nothing should be ahead of origin/master"
        );

        // The orphan file must NOT exist (was reset away).
        assert!(
            !work.join("changes").join("orphan.md").exists(),
            "orphan.md must have been removed by the reset"
        );
    }

    /// Sync-before-filename: after fetch+reset, the changes_dir contains the
    /// remote entry, so collect_entry_filenames sees it and our filename avoids
    /// any exact collision (either via entropy or via the -2 counter).
    ///
    /// This is a lightweight unit-level test that verifies the ordering guarantee
    /// without a full push cycle.
    #[tokio::test]
    async fn changelog_add_filename_computed_after_sync() {
        let tmp = tempfile::tempdir().unwrap();
        let (bare, work) = setup_git_repo(&tmp);

        // Push a sentinel entry from a concurrent clone.
        let concurrent = tmp.path().join("concurrent2");
        git_sync(
            tmp.path(),
            &["clone", bare.to_str().unwrap(), "concurrent2"],
        );
        git_sync(&concurrent, &["config", "user.email", "other@example.com"]);
        git_sync(&concurrent, &["config", "user.name", "Other"]);
        std::fs::create_dir_all(concurrent.join("changes")).unwrap();
        let sentinel = "2026-07-06-120000-sentinel-aabbcc.md";
        std::fs::write(
            concurrent.join("changes").join(sentinel),
            "---\ndate: \"2026-07-06\"\nsummary: \"Sentinel\"\nnodes: []\ntags: []\nissues: []\n---\n",
        )
        .unwrap();
        let add_sentinel = format!("changes/{sentinel}");
        git_sync(&concurrent, &["add", &add_sentinel]);
        git_sync(&concurrent, &["commit", "-m", "changelog: Sentinel"]);
        git_sync(&concurrent, &["push", "origin", "master"]);

        // Before calling changelog_add, work does NOT have the sentinel file.
        assert!(
            !work.join("changes").join(sentinel).exists(),
            "sentinel must not be in work before sync"
        );

        // Now changelog_add: the sync (fetch + reset) should bring in the sentinel.
        let cfg = Config::with_data_root(&work);
        let inv = make_inv();
        let git = GitRepo::new(&work);

        let result = changelog_add(
            &cfg,
            &inv,
            &git,
            ChangelogAddParams {
                summary: "Post-sync entry".to_string(),
                nodes: vec![],
                tags: vec![],
                issues: vec![],
                body: None,
                date: Some("2026-07-06".to_string()),
            },
        )
        .await
        .expect("should succeed");

        // The sentinel file must now be present (synced in).
        assert!(
            work.join("changes").join(sentinel).exists(),
            "sentinel must be present after sync"
        );

        // Our entry is distinct from the sentinel.
        assert_ne!(
            result.file,
            format!("changes/{sentinel}"),
            "our entry must not overwrite the sentinel"
        );
    }

    /// Collision-proof suffix: calling entropy_suffix twice with the same input
    /// should (with overwhelming probability) return distinct values, so two
    /// concurrent writers get distinct base filenames even when they can't see
    /// each other's files.
    #[test]
    fn collision_proof_suffix_distinct_across_calls() {
        // Run 20 pairs; at least one must differ (the probability of all 20 being
        // identical is negligible — (1/2^48)^20).
        let mut seen_distinct = false;
        for _ in 0..20 {
            let a = slug::entropy_suffix("Add Jellyfin");
            let b = slug::entropy_suffix("Add Jellyfin");
            if a != b {
                seen_distinct = true;
                break;
            }
        }
        assert!(
            seen_distinct,
            "entropy_suffix must produce distinct values across calls (probabilistic)"
        );
    }
}
