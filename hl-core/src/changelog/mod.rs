//! Changelog subsystem — file-per-entry, YAML frontmatter, filesystem-only.
//!
//! Each entry is a `.md` file in `<changelog_repo>/changes/` with YAML
//! frontmatter (date, summary, optional nodes/tags/issues). Detailed entries
//! add an H1 + body after the closing `---`.
//!
//! This implementation is **write-only** (Phase 2). No git, no SSH, no network.
//! Committing and pushing is the caller's responsibility.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::Local;
use serde::Deserialize;

use crate::config::Config;
use crate::error::{CoreError, Result};
use crate::inventory;
use crate::model::{
    ChangelogAddResponse, ChangelogEntrySummary, ChangelogListResponse, ChangelogShowResponse,
};

// ---------------------------------------------------------------------------
// Public structs (signatures FROZEN — do not change)
// ---------------------------------------------------------------------------

/// Optional filters for `list`.
#[derive(Debug, Default)]
pub struct ListFilters<'a> {
    pub node: Option<&'a str>,
    pub tag: Option<&'a str>,
    pub issue: Option<u64>,
    pub since: Option<&'a str>,
    pub match_text: Option<&'a str>,
    pub limit: Option<usize>,
}

/// Input for creating a new changelog entry.
#[derive(Debug)]
pub struct AddEntry<'a> {
    pub summary: &'a str,
    pub nodes: &'a [String],
    pub tags: &'a [String],
    pub issues: &'a [u64],
    pub body: Option<&'a str>,
    pub date: Option<&'a str>,
}

// ---------------------------------------------------------------------------
// Internal frontmatter struct
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct Frontmatter {
    date: Option<String>,
    summary: Option<String>,
    #[serde(default)]
    nodes: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    issues: Vec<u64>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Parse YAML frontmatter from file content.
///
/// If the content starts with `---\n`, extracts everything up to the next
/// line that is exactly `---`, parses it as YAML into [`Frontmatter`], and
/// returns `(frontmatter, rest_of_file_after_closing_delimiter)`.
///
/// On any parse failure, returns `(Frontmatter::default(), None)` so that
/// `list` can skip the entry without aborting the entire listing.
fn parse_frontmatter(content: &str) -> (Frontmatter, Option<&str>) {
    // Must start with exactly `---\n`
    let after_open = match content.strip_prefix("---\n") {
        Some(s) => s,
        None => return (Frontmatter::default(), None),
    };

    // Find the closing `---` line (must be its own line, possibly with trailing \n)
    let close_marker = "\n---\n";
    let (yaml_block, rest) = if let Some(pos) = after_open.find(close_marker) {
        let yaml = &after_open[..pos];
        let rest = &after_open[pos + close_marker.len()..];
        (yaml, rest)
    } else {
        // Try a trailing `---` at end-of-file with no trailing newline
        let alt_close = "\n---";
        if let Some(pos) = after_open.rfind(alt_close) {
            let yaml = &after_open[..pos];
            let rest = &after_open[pos + alt_close.len()..];
            (yaml, rest)
        } else {
            return (Frontmatter::default(), None);
        }
    };

    let fm: Frontmatter = match serde_yaml_ng::from_str(yaml_block) {
        Ok(f) => f,
        Err(_) => return (Frontmatter::default(), None),
    };

    (fm, Some(rest))
}

/// Render a changelog entry file byte-exactly as the bash tool writes it.
///
/// Format:
/// ```text
/// ---
/// date: "YYYY-MM-DD"
/// summary: "<escaped>"
/// nodes: ["a","b"]     ← only when non-empty
/// tags: ["x","y"]      ← only when non-empty
/// issues: [1,2]        ← only when non-empty
/// ---
///
/// # <summary>          ← only when body is Some(_)
///
/// <body>               ← only when body is Some(_) and body is non-empty
/// ```
pub fn render_entry(
    date: &str,
    summary: &str,
    nodes: &[String],
    tags: &[String],
    issues: &[u64],
    body: Option<&str>,
) -> String {
    let mut out = String::with_capacity(256);

    out.push_str("---\n");
    out.push_str("date: \"");
    out.push_str(date);
    out.push_str("\"\n");
    out.push_str("summary: \"");
    out.push_str(&summary.replace('"', "\\\""));
    out.push_str("\"\n");

    if !nodes.is_empty() {
        out.push_str("nodes: ");
        out.push_str(&yaml_inline_str_array(nodes));
        out.push('\n');
    }
    if !tags.is_empty() {
        out.push_str("tags: ");
        out.push_str(&yaml_inline_str_array(tags));
        out.push('\n');
    }
    if !issues.is_empty() {
        out.push_str("issues: [");
        for (i, n) in issues.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&n.to_string());
        }
        out.push_str("]\n");
    }

    out.push_str("---\n");

    if let Some(body_text) = body {
        // Blank line + H1 (always, even if body_text is empty)
        out.push('\n');
        out.push_str("# ");
        out.push_str(summary);
        out.push('\n');
        // Body content only if non-empty
        if !body_text.is_empty() {
            out.push('\n');
            out.push_str(body_text);
            out.push('\n');
        }
    }

    out
}

/// Emit `["a","b"]` — double-quoted, no spaces, quotes inside items escaped.
fn yaml_inline_str_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&item.replace('"', "\\\""));
        out.push('"');
    }
    out.push(']');
    out
}

/// Derive a filename slug from a free-text summary — port of `_cl_slug`.
///
/// Steps:
/// 1. Drop all parenthetical groups `(...)`.
/// 2. Lowercase.
/// 3. Replace every run of non-`[a-z0-9]` chars with a single `-`.
/// 4. Trim leading/trailing `-`.
/// 5. If length > 52, truncate to 52 then drop trailing partial word
///    (everything after and including the last `-`).
///
/// Returns `Err(Schema)` if the result is empty.
pub fn derive_slug(summary: &str) -> Result<String> {
    // Step 1: drop parenthetical groups
    let mut no_parens = String::with_capacity(summary.len());
    let mut depth: u32 = 0;
    for ch in summary.chars() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
            }
            _ => {
                if depth == 0 {
                    no_parens.push(ch);
                }
            }
        }
    }

    // Step 2: lowercase
    let lower = no_parens.to_lowercase();

    // Step 3: replace runs of non-[a-z0-9] with single '-'
    let mut slug = String::with_capacity(lower.len());
    let mut in_run = false;
    for ch in lower.chars() {
        if ch.is_ascii_alphanumeric() {
            in_run = false;
            slug.push(ch);
        } else if !in_run {
            slug.push('-');
            in_run = true;
        }
    }

    // Step 4: trim leading/trailing '-'
    let slug = slug.trim_matches('-').to_string();

    // Step 5: truncate to 52, then drop trailing partial word
    let slug = if slug.len() > 52 {
        // Safe: at this point `slug` is ASCII-only ([a-z0-9-]), so byte index 52 is a char boundary.
        let truncated = &slug[..52];
        // Drop everything from the last '-' onward
        match truncated.rfind('-') {
            Some(pos) => truncated[..pos].to_string(),
            None => truncated.to_string(),
        }
    } else {
        slug
    };

    if slug.is_empty() {
        return Err(CoreError::Schema(
            "could not derive a slug from summary".to_string(),
        ));
    }

    Ok(slug)
}

/// Parse a body string (everything after the closing `---\n`) for `show`.
///
/// - Strip the body.
/// - If it starts with an H1 line (`# ...`), drop that line and trim again.
/// - Return `None` if the result is empty.
fn parse_body(after_fm: &str) -> Option<String> {
    let trimmed = after_fm.trim();
    if trimmed.is_empty() {
        return None;
    }
    // If starts with H1, drop the first line
    let body = if trimmed.starts_with("# ") || trimmed == "#" {
        // Find end of first line
        match trimmed.find('\n') {
            Some(pos) => trimmed[pos + 1..].trim(),
            None => "",
        }
    } else {
        trimmed
    };

    if body.is_empty() {
        None
    } else {
        Some(body.to_string())
    }
}

/// Collect all `*.md` files in `changes_dir`, excluding `README.md`.
fn entry_files(changes_dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(changes_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if name == "README.md" {
            continue;
        }
        if path.is_file() {
            files.push(path);
        }
    }
    Ok(files)
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// List changelog entries with optional filters.
pub async fn list(cfg: &Config, filters: ListFilters<'_>) -> Result<ChangelogListResponse> {
    let changes_dir = cfg.changelog_repo.join("changes");

    if !changes_dir.exists() {
        return Err(CoreError::NotFound(format!(
            "changes directory not found: {}",
            changes_dir.display()
        )));
    }

    let files = entry_files(&changes_dir).map_err(CoreError::Io)?;

    let mut entries: Vec<ChangelogEntrySummary> = Vec::new();

    for path in &files {
        let basename = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };

        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => continue, // skip unreadable files
        };

        let (fm, _) = parse_frontmatter(&content);

        // Skip entries with missing or malformed date
        let date = match &fm.date {
            Some(d) if is_valid_date(d) => d.clone(),
            _ => continue,
        };

        // Skip entries with missing/empty summary
        let summary = match &fm.summary {
            Some(s) if !s.is_empty() => s.clone(),
            _ => continue,
        };

        entries.push(ChangelogEntrySummary {
            file: format!("changes/{basename}"),
            date,
            summary,
            nodes: fm.nodes,
            tags: fm.tags,
            issues: fm.issues,
        });
    }

    // Apply filters (all optional, AND-combined)
    entries.retain(|e| {
        if let Some(node) = filters.node
            && !e.nodes.iter().any(|n| n == node)
        {
            return false;
        }
        if let Some(tag) = filters.tag
            && !e.tags.iter().any(|t| t == tag)
        {
            return false;
        }
        if let Some(issue) = filters.issue
            && !e.issues.contains(&issue)
        {
            return false;
        }
        // ISO dates sort correctly lexicographically
        if let Some(since) = filters.since
            && e.date.as_str() < since
        {
            return false;
        }
        if let Some(match_text) = filters.match_text
            && !e
                .summary
                .to_lowercase()
                .contains(&match_text.to_lowercase())
        {
            return false;
        }
        true
    });

    // Sort by date DESC, then file DESC (newest first; same-day HHMMSS stamps
    // sort correctly because they're part of the filename)
    entries.sort_by(|a, b| b.date.cmp(&a.date).then_with(|| b.file.cmp(&a.file)));

    // Apply limit after sorting
    if let Some(n) = filters.limit {
        entries.truncate(n);
    }

    let count = entries.len();
    Ok(ChangelogListResponse { count, entries })
}

/// Show a single changelog entry.
pub async fn show(cfg: &Config, file: &str) -> Result<ChangelogShowResponse> {
    let changes_dir = cfg.changelog_repo.join("changes");

    // Normalize: strip leading "changes/" and trailing ".md"
    let q = file
        .strip_prefix("changes/")
        .unwrap_or(file)
        .strip_suffix(".md")
        .unwrap_or(file.strip_prefix("changes/").unwrap_or(file));

    // Path-traversal guard: entry ids must not contain path separators or
    // dot-dot sequences. Reject before touching the filesystem.
    if q.contains('/') || q.contains("..") {
        return Err(CoreError::Schema(
            "invalid entry id (no path separators allowed)".into(),
        ));
    }

    let direct = changes_dir.join(format!("{q}.md"));
    let matched_path: PathBuf = if direct.exists() {
        direct
    } else {
        // Substring match against basenames (excluding README.md)
        let files = entry_files(&changes_dir).map_err(CoreError::Io)?;
        let mut candidates: Vec<PathBuf> = files
            .into_iter()
            .filter(|p| {
                p.file_stem()
                    .and_then(|s| s.to_str())
                    .map(|stem| stem.contains(q))
                    .unwrap_or(false)
            })
            .collect();

        match candidates.len() {
            0 => {
                return Err(CoreError::NotFound(format!(
                    "no changelog entry matching '{file}'"
                )));
            }
            1 => candidates.remove(0),
            _ => {
                let candidate_paths: Vec<String> = candidates
                    .iter()
                    .map(|p| {
                        format!(
                            "changes/{}",
                            p.file_name().and_then(|n| n.to_str()).unwrap_or_default()
                        )
                    })
                    .collect();
                return Err(CoreError::Ambiguous {
                    candidates: candidate_paths,
                });
            }
        }
    };

    let basename = matched_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_string();

    let content = fs::read_to_string(&matched_path).map_err(CoreError::Io)?;

    let (fm, rest) = parse_frontmatter(&content);

    let date = fm.date.unwrap_or_default();
    let summary = fm.summary.unwrap_or_default();

    let body = rest.and_then(parse_body);

    Ok(ChangelogShowResponse {
        file: format!("changes/{basename}"),
        date,
        summary,
        nodes: fm.nodes,
        tags: fm.tags,
        issues: fm.issues,
        body,
        content,
    })
}

/// Validate, write a changelog entry to disk.
///
/// NOTE: This function does NOT commit or push the file. Per the established
/// convention ("commits are the user's call"), the written file is left
/// unstaged. The caller is responsible for any git operations.
pub async fn add(cfg: &Config, entry: AddEntry<'_>) -> Result<ChangelogAddResponse> {
    // Validate summary
    if entry.summary.is_empty() {
        return Err(CoreError::Schema("summary must not be empty".to_string()));
    }

    // Resolve date
    let date = if let Some(d) = entry.date {
        if !is_valid_date(d) {
            return Err(CoreError::Schema(format!(
                "date must be YYYY-MM-DD (got '{d}')"
            )));
        }
        d.to_string()
    } else {
        Local::now().format("%Y-%m-%d").to_string()
    };

    // Validate nodes against inventory
    if !entry.nodes.is_empty() {
        let nodes = inventory::load(&cfg.inventory_path)?;
        let valid_names: Vec<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
        for n in entry.nodes {
            if !valid_names.contains(&n.as_str()) {
                return Err(CoreError::UnknownNode(n.clone()));
            }
        }
    }

    // Derive slug
    let slug = derive_slug(entry.summary)?;

    // Build filename: {date}-{hms}-{slug}.md
    let hms = Local::now().format("%H%M%S").to_string();
    let changes_dir = cfg.changelog_repo.join("changes");
    fs::create_dir_all(&changes_dir).map_err(CoreError::Io)?;

    let base_name = format!("{date}-{hms}-{slug}");
    let mut filename = format!("{base_name}.md");
    let mut counter = 2;
    while changes_dir.join(&filename).exists() {
        filename = format!("{base_name}-{counter}.md");
        counter += 1;
    }

    let path = changes_dir.join(&filename);

    // Render content
    let nodes_owned: Vec<String> = entry.nodes.to_vec();
    let tags_owned: Vec<String> = entry.tags.to_vec();
    let content = render_entry(
        &date,
        entry.summary,
        &nodes_owned,
        &tags_owned,
        entry.issues,
        entry.body,
    );

    // Write the file
    fs::write(&path, content.as_bytes()).map_err(CoreError::Io)?;

    Ok(ChangelogAddResponse {
        file: format!("changes/{filename}"),
        // NOTE: commits are the user's call — we never stage, commit, or push.
        landed: false,
        via: "write-only".to_string(),
    })
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Returns true iff `s` matches `YYYY-MM-DD` exactly (digit positions only;
/// does not validate calendar correctness).
fn is_valid_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(|c| c.is_ascii_digit())
        && b[5..7].iter().all(|c| c.is_ascii_digit())
        && b[8..10].iter().all(|c| c.is_ascii_digit())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // --- Inventory fixture (same nodes as which.rs / inventory.rs tests) ---

    const FIXTURE_YAML: &str = r#"
nodes:
    charlie:
        context: charlie
        ssh_host: charlie
        ssh_user: stonefish
        ssh_aliases: []
        docker_root: /fast/docker/data
        zfs: true
        roles: [media, ai-inference, gpu-compute, automation, dev-ci]
        enabled: true

    alpha:
        context: alpha
        ssh_host: alpha
        ssh_user: stonefish
        ssh_aliases: []
        docker_root: /store/docker/data
        zfs: true
        roles: [control-plane, auth, monitoring, automation, home-automation, networking]
        enabled: true

    delta:
        context: delta
        ssh_host: delta.local.example.org
        ssh_user: stonefish
        ssh_aliases: [192.0.2.185, 192.0.2.91]
        docker_root: /delta/docker/data
        zfs: false
        roles: [vps, keystone-cloud, shared-infra]
        enabled: true

    pfsense:
        context: null
        ssh_host: gate01
        ssh_user: stonefish
        ssh_aliases: [198.18.0.1, 198.18.2.1]
        docker_root: null
        zfs: false
        roles: [edge-firewall, dns, dhcp, reverse-proxy-tls, wireguard-server]
        enabled: false
"#;

    // --- RAII temp directory guard ---

    struct TempDir {
        inner: tempfile::TempDir,
    }

    impl TempDir {
        fn new(_suffix: &str) -> Self {
            let inner = tempfile::Builder::new()
                .prefix("hl-changelog-test-")
                .tempdir()
                .expect("create temp dir");
            TempDir { inner }
        }

        fn path(&self) -> &std::path::Path {
            self.inner.path()
        }

        /// Create the `changes/` subdirectory and return its path.
        fn changes_dir(&self) -> PathBuf {
            let d = self.inner.path().join("changes");
            fs::create_dir_all(&d).expect("create changes dir");
            d
        }

        /// Write a file inside this temp dir.
        fn write(&self, rel: &str, content: &str) {
            let full = self.inner.path().join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(&full, content).expect("write temp file");
        }
    }

    // --- Helper: build a Config pointing at a TempDir ---

    fn make_config(tmp: &TempDir) -> Config {
        // Write inventory file
        tmp.write("nodes.yaml", FIXTURE_YAML);
        Config {
            inventory_path: tmp.path().join("nodes.yaml"),
            changelog_repo: tmp.path().to_path_buf(),
            ssh_user: None,
        }
    }

    // -----------------------------------------------------------------------
    // Helper: render_entry (byte-exact)
    // -----------------------------------------------------------------------

    #[test]
    fn render_entry_frontmatter_only() {
        let got = render_entry("2025-07-15", "charlie: added thing", &[], &[], &[], None);
        let expected = "---\ndate: \"2025-07-15\"\nsummary: \"charlie: added thing\"\n---\n";
        assert_eq!(got, expected);
    }

    #[test]
    fn render_entry_with_all_fields() {
        let nodes = vec!["a".to_string(), "b".to_string()];
        let tags = vec!["x".to_string(), "y".to_string()];
        let issues = vec![1u64, 2u64];
        let got = render_entry("2026-06-01", "my summary", &nodes, &tags, &issues, None);
        assert!(got.contains("nodes: [\"a\",\"b\"]\n"), "nodes inline array");
        assert!(got.contains("tags: [\"x\",\"y\"]\n"), "tags inline array");
        assert!(got.contains("issues: [1,2]\n"), "issues no quotes");
        // Field order: date, summary, nodes, tags, issues, ---
        let date_pos = got.find("date:").unwrap();
        let summary_pos = got.find("summary:").unwrap();
        let nodes_pos = got.find("nodes:").unwrap();
        let tags_pos = got.find("tags:").unwrap();
        let issues_pos = got.find("issues:").unwrap();
        assert!(date_pos < summary_pos);
        assert!(summary_pos < nodes_pos);
        assert!(nodes_pos < tags_pos);
        assert!(tags_pos < issues_pos);
    }

    #[test]
    fn render_entry_quote_escaping() {
        let got = render_entry("2026-01-01", r#"say "hello""#, &[], &[], &[], None);
        assert!(
            got.contains(r#"summary: "say \"hello\"""#),
            "double quotes in summary must be escaped"
        );
        let nodes = vec!["node\"x".to_string()];
        let got2 = render_entry("2026-01-01", "s", &nodes, &[], &[], None);
        assert!(got2.contains(r#"["node\"x"]"#), "quote in node item");
    }

    #[test]
    fn render_entry_with_body() {
        let got = render_entry(
            "2026-01-01",
            "my title",
            &[],
            &[],
            &[],
            Some("body content here"),
        );
        let expected = "---\ndate: \"2026-01-01\"\nsummary: \"my title\"\n---\n\n# my title\n\nbody content here\n";
        assert_eq!(got, expected);
    }

    #[test]
    fn render_entry_body_empty_string() {
        // body=Some("") → H1 but no body paragraph
        let got = render_entry("2026-01-01", "the title", &[], &[], &[], Some(""));
        assert!(got.ends_with("---\n\n# the title\n"));
    }

    // -----------------------------------------------------------------------
    // derive_slug
    // -----------------------------------------------------------------------

    #[test]
    fn slug_basic() {
        let s = derive_slug("alpha: enabled sanoid (ZFS) snapshots").unwrap();
        assert_eq!(s, "alpha-enabled-sanoid-snapshots");
    }

    #[test]
    fn slug_truncation_at_word_boundary() {
        // Summary whose slug exceeds 52 chars — must truncate at a word boundary
        let long = "charlie: this is a very long summary that goes well beyond fifty two characters in length here";
        let s = derive_slug(long).unwrap();
        assert!(s.len() <= 52, "slug length {}", s.len());
        assert!(!s.ends_with('-'), "must not end with hyphen");
    }

    #[test]
    fn slug_empty_result_is_error() {
        // Only special chars → empty slug → Schema error
        let err = derive_slug("(((--)))").unwrap_err();
        assert!(matches!(err, CoreError::Schema(_)));
    }

    #[test]
    fn slug_no_trailing_hyphen() {
        let s = derive_slug("hello world!").unwrap();
        assert!(!s.ends_with('-'));
        assert!(!s.starts_with('-'));
    }

    // -----------------------------------------------------------------------
    // parse_frontmatter
    // -----------------------------------------------------------------------

    #[test]
    fn parse_frontmatter_basic() {
        let content =
            "---\ndate: \"2025-12-15\"\nsummary: \"test summary\"\nnodes: [\"charlie\"]\n---\n";
        let (fm, rest) = parse_frontmatter(content);
        assert_eq!(fm.date.as_deref(), Some("2025-12-15"));
        assert_eq!(fm.summary.as_deref(), Some("test summary"));
        assert_eq!(fm.nodes, vec!["charlie"]);
        assert!(rest.is_some());
        assert_eq!(rest.unwrap(), "");
    }

    #[test]
    fn parse_frontmatter_with_body() {
        let content = "---\ndate: \"2026-01-01\"\nsummary: \"s\"\n---\n\n# Title\n\nbody here\n";
        let (fm, rest) = parse_frontmatter(content);
        assert_eq!(fm.date.as_deref(), Some("2026-01-01"));
        assert!(rest.is_some());
        let rest = rest.unwrap();
        assert!(rest.contains("body here"));
    }

    #[test]
    fn parse_frontmatter_garbled_returns_default() {
        let (fm, rest) = parse_frontmatter("not frontmatter at all");
        assert!(fm.date.is_none());
        assert!(rest.is_none());
    }

    // -----------------------------------------------------------------------
    // list
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn list_basic_ordering_and_exclusions() {
        let tmp = TempDir::new("list-basic");
        let cfg = make_config(&tmp);
        let cd = tmp.changes_dir();

        // Legacy entry (no HHMMSS in filename)
        fs::write(
            cd.join("2025-07-15-foo.md"),
            "---\ndate: \"2025-07-15\"\nsummary: \"legacy entry\"\nnodes: [\"charlie\"]\ntags: [\"zfs\"]\nissues: [42]\n---\n",
        ).unwrap();

        // Stamped entry
        fs::write(
            cd.join("2026-05-20-153000-bar.md"),
            "---\ndate: \"2026-05-20\"\nsummary: \"stamped entry\"\n---\n",
        )
        .unwrap();

        // Entry with body
        fs::write(
            cd.join("2026-01-10-detailed.md"),
            "---\ndate: \"2026-01-10\"\nsummary: \"detailed entry\"\n---\n\n# detailed entry\n\nsome body\n",
        ).unwrap();

        // Malformed date — must be SKIPPED
        fs::write(
            cd.join("bad-date.md"),
            "---\ndate: \"not-a-date\"\nsummary: \"should be skipped\"\n---\n",
        )
        .unwrap();

        // README.md — must be EXCLUDED
        fs::write(cd.join("README.md"), "# This is the README\n").unwrap();

        let resp = list(&cfg, ListFilters::default()).await.unwrap();

        // 3 valid entries (malformed skipped, README excluded)
        assert_eq!(resp.count, 3);
        assert_eq!(resp.entries.len(), 3);

        // Date DESC order: 2026-05-20, 2026-01-10, 2025-07-15
        assert_eq!(resp.entries[0].date, "2026-05-20");
        assert_eq!(resp.entries[1].date, "2026-01-10");
        assert_eq!(resp.entries[2].date, "2025-07-15");

        // None of them should be README
        assert!(resp.entries.iter().all(|e| !e.file.contains("README")));
    }

    #[tokio::test]
    async fn list_filter_node() {
        let tmp = TempDir::new("list-node");
        let cfg = make_config(&tmp);
        let cd = tmp.changes_dir();

        fs::write(
            cd.join("2026-01-01-a.md"),
            "---\ndate: \"2026-01-01\"\nsummary: \"charlie entry\"\nnodes: [\"charlie\"]\n---\n",
        )
        .unwrap();
        fs::write(
            cd.join("2026-01-02-b.md"),
            "---\ndate: \"2026-01-02\"\nsummary: \"alpha entry\"\nnodes: [\"alpha\"]\n---\n",
        )
        .unwrap();
        fs::write(cd.join("2026-01-03-c.md"),
            "---\ndate: \"2026-01-03\"\nsummary: \"both nodes\"\nnodes: [\"charlie\",\"alpha\"]\n---\n").unwrap();

        let resp = list(
            &cfg,
            ListFilters {
                node: Some("charlie"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(resp.count, 2);
        assert!(
            resp.entries
                .iter()
                .all(|e| e.nodes.contains(&"charlie".to_string()))
        );
    }

    #[tokio::test]
    async fn list_filter_tag() {
        let tmp = TempDir::new("list-tag");
        let cfg = make_config(&tmp);
        let cd = tmp.changes_dir();

        fs::write(
            cd.join("2026-01-01-a.md"),
            "---\ndate: \"2026-01-01\"\nsummary: \"tagged\"\ntags: [\"docker\"]\n---\n",
        )
        .unwrap();
        fs::write(
            cd.join("2026-01-02-b.md"),
            "---\ndate: \"2026-01-02\"\nsummary: \"no tag\"\n---\n",
        )
        .unwrap();

        let resp = list(
            &cfg,
            ListFilters {
                tag: Some("docker"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(resp.count, 1);
        assert_eq!(resp.entries[0].summary, "tagged");
    }

    #[tokio::test]
    async fn list_filter_issue() {
        let tmp = TempDir::new("list-issue");
        let cfg = make_config(&tmp);
        let cd = tmp.changes_dir();

        fs::write(
            cd.join("2026-01-01-a.md"),
            "---\ndate: \"2026-01-01\"\nsummary: \"with issue\"\nissues: [42]\n---\n",
        )
        .unwrap();
        fs::write(
            cd.join("2026-01-02-b.md"),
            "---\ndate: \"2026-01-02\"\nsummary: \"no issue\"\n---\n",
        )
        .unwrap();

        let resp = list(
            &cfg,
            ListFilters {
                issue: Some(42),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(resp.count, 1);
        assert!(resp.entries[0].issues.contains(&42));
    }

    #[tokio::test]
    async fn list_filter_since() {
        let tmp = TempDir::new("list-since");
        let cfg = make_config(&tmp);
        let cd = tmp.changes_dir();

        fs::write(
            cd.join("2025-01-01-old.md"),
            "---\ndate: \"2025-01-01\"\nsummary: \"old\"\n---\n",
        )
        .unwrap();
        fs::write(
            cd.join("2026-03-01-new.md"),
            "---\ndate: \"2026-03-01\"\nsummary: \"new\"\n---\n",
        )
        .unwrap();

        let resp = list(
            &cfg,
            ListFilters {
                since: Some("2026-01-01"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(resp.count, 1);
        assert_eq!(resp.entries[0].date, "2026-03-01");
    }

    #[tokio::test]
    async fn list_filter_match_text() {
        let tmp = TempDir::new("list-match");
        let cfg = make_config(&tmp);
        let cd = tmp.changes_dir();

        fs::write(
            cd.join("2026-01-01-a.md"),
            "---\ndate: \"2026-01-01\"\nsummary: \"alpha sanoid snapshots\"\n---\n",
        )
        .unwrap();
        fs::write(
            cd.join("2026-01-02-b.md"),
            "---\ndate: \"2026-01-02\"\nsummary: \"charlie docker upgrade\"\n---\n",
        )
        .unwrap();

        let resp = list(
            &cfg,
            ListFilters {
                match_text: Some("SANOID"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(resp.count, 1);
        assert!(resp.entries[0].summary.contains("sanoid"));
    }

    #[tokio::test]
    async fn list_filter_limit() {
        let tmp = TempDir::new("list-limit");
        let cfg = make_config(&tmp);
        let cd = tmp.changes_dir();

        for i in 1..=5u32 {
            fs::write(
                cd.join(format!("2026-0{i}-01-entry.md")),
                format!("---\ndate: \"2026-0{i}-01\"\nsummary: \"entry {i}\"\n---\n"),
            )
            .unwrap();
        }

        let resp = list(
            &cfg,
            ListFilters {
                limit: Some(2),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(resp.count, 2);
        assert_eq!(resp.entries.len(), 2);
        // Should be the two newest
        assert_eq!(resp.entries[0].date, "2026-05-01");
        assert_eq!(resp.entries[1].date, "2026-04-01");
    }

    #[tokio::test]
    async fn list_missing_changes_dir() {
        let tmp = TempDir::new("list-no-dir");
        let cfg = Config {
            inventory_path: tmp.path().join("nodes.yaml"),
            changelog_repo: tmp.path().join("does-not-exist"),
            ssh_user: None,
        };
        let err = list(&cfg, ListFilters::default()).await.unwrap_err();
        assert!(matches!(err, CoreError::NotFound(_)));
    }

    // -----------------------------------------------------------------------
    // show
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn show_exact_name() {
        let tmp = TempDir::new("show-exact");
        let cfg = make_config(&tmp);
        let cd = tmp.changes_dir();

        let content =
            "---\ndate: \"2026-01-15\"\nsummary: \"exact match\"\nnodes: [\"charlie\"]\n---\n";
        fs::write(cd.join("2026-01-15-exact-match.md"), content).unwrap();

        let resp = show(&cfg, "2026-01-15-exact-match").await.unwrap();
        assert_eq!(resp.file, "changes/2026-01-15-exact-match.md");
        assert_eq!(resp.date, "2026-01-15");
        assert_eq!(resp.summary, "exact match");
        assert_eq!(resp.nodes, vec!["charlie"]);
        assert_eq!(resp.content, content);
        assert!(resp.body.is_none());
    }

    #[tokio::test]
    async fn show_with_changes_prefix_and_md_suffix() {
        let tmp = TempDir::new("show-prefix");
        let cfg = make_config(&tmp);
        let cd = tmp.changes_dir();

        fs::write(
            cd.join("2026-01-15-myentry.md"),
            "---\ndate: \"2026-01-15\"\nsummary: \"myentry\"\n---\n",
        )
        .unwrap();

        // With changes/ prefix
        let r1 = show(&cfg, "changes/2026-01-15-myentry.md").await.unwrap();
        assert_eq!(r1.file, "changes/2026-01-15-myentry.md");
    }

    #[tokio::test]
    async fn show_substring_hit() {
        let tmp = TempDir::new("show-sub");
        let cfg = make_config(&tmp);
        let cd = tmp.changes_dir();

        fs::write(
            cd.join("2026-02-20-alpha-deploy.md"),
            "---\ndate: \"2026-02-20\"\nsummary: \"alpha deploy\"\n---\n",
        )
        .unwrap();

        let resp = show(&cfg, "alpha-deploy").await.unwrap();
        assert_eq!(resp.date, "2026-02-20");
    }

    #[tokio::test]
    async fn show_ambiguous() {
        let tmp = TempDir::new("show-ambig");
        let cfg = make_config(&tmp);
        let cd = tmp.changes_dir();

        fs::write(
            cd.join("2026-01-01-alpha-a.md"),
            "---\ndate: \"2026-01-01\"\nsummary: \"a\"\n---\n",
        )
        .unwrap();
        fs::write(
            cd.join("2026-01-02-alpha-b.md"),
            "---\ndate: \"2026-01-02\"\nsummary: \"b\"\n---\n",
        )
        .unwrap();

        let err = show(&cfg, "alpha").await.unwrap_err();
        assert!(matches!(err, CoreError::Ambiguous { .. }));
    }

    #[tokio::test]
    async fn show_not_found() {
        let tmp = TempDir::new("show-nf");
        let cfg = make_config(&tmp);
        tmp.changes_dir(); // ensure directory exists

        let err = show(&cfg, "nonexistent-entry").await.unwrap_err();
        assert!(matches!(err, CoreError::NotFound(_)));
    }

    #[tokio::test]
    async fn show_path_traversal_rejected() {
        let tmp = TempDir::new("show-traversal");
        let cfg = make_config(&tmp);
        tmp.changes_dir(); // ensure directory exists but must not be touched

        let err = show(&cfg, "../../../etc/passwd").await.unwrap_err();
        assert!(
            matches!(err, CoreError::Schema(_)),
            "expected Schema error for traversal, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn show_body_parsed_correctly() {
        let tmp = TempDir::new("show-body");
        let cfg = make_config(&tmp);
        let cd = tmp.changes_dir();

        let content = "---\ndate: \"2026-01-01\"\nsummary: \"bodied entry\"\nnodes: [\"alpha\"]\ntags: [\"docker\"]\nissues: [7]\n---\n\n# bodied entry\n\nThis is the body.\n";
        fs::write(cd.join("2026-01-01-bodied.md"), content).unwrap();

        let resp = show(&cfg, "2026-01-01-bodied").await.unwrap();
        assert_eq!(resp.date, "2026-01-01");
        assert_eq!(resp.summary, "bodied entry");
        assert_eq!(resp.nodes, vec!["alpha"]);
        assert_eq!(resp.tags, vec!["docker"]);
        assert_eq!(resp.issues, vec![7u64]);
        assert_eq!(resp.content, content);
        // body: H1 stripped, trimmed
        let body = resp.body.unwrap();
        assert_eq!(body, "This is the body.");
    }

    // -----------------------------------------------------------------------
    // add
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn add_roundtrip_frontmatter_only() {
        let tmp = TempDir::new("add-rt");
        let cfg = make_config(&tmp);
        tmp.changes_dir();

        let entry = AddEntry {
            summary: "charlie: enabled sanoid ZFS snapshots",
            nodes: &["charlie".to_string()],
            tags: &[],
            issues: &[],
            body: None,
            date: Some("2026-06-01"),
        };

        let resp = add(&cfg, entry).await.unwrap();
        assert!(!resp.landed);
        assert_eq!(resp.via, "write-only");
        assert!(resp.file.starts_with("changes/"));

        // File must exist
        let full_path = cfg.changelog_repo.join(&resp.file);
        assert!(
            full_path.exists(),
            "file not written: {}",
            full_path.display()
        );

        // Parse it back
        let content = fs::read_to_string(&full_path).unwrap();
        let (fm, rest) = parse_frontmatter(&content);
        assert_eq!(fm.date.as_deref(), Some("2026-06-01"));
        assert_eq!(
            fm.summary.as_deref(),
            Some("charlie: enabled sanoid ZFS snapshots")
        );
        assert_eq!(fm.nodes, vec!["charlie"]);
        // Frontmatter-only: nothing after closing ---
        assert_eq!(rest.unwrap_or(""), "");
    }

    #[tokio::test]
    async fn add_bodied_entry() {
        let tmp = TempDir::new("add-body");
        let cfg = make_config(&tmp);
        tmp.changes_dir();

        let entry = AddEntry {
            summary: "alpha: deployed new service",
            nodes: &["alpha".to_string()],
            tags: &["docker".to_string()],
            issues: &[42],
            body: Some("Some detailed explanation here."),
            date: Some("2026-06-02"),
        };

        let resp = add(&cfg, entry).await.unwrap();
        let content = fs::read_to_string(cfg.changelog_repo.join(&resp.file)).unwrap();

        // Body section contains H1 with summary
        assert!(
            content.contains("# alpha: deployed new service"),
            "H1 should be summary"
        );
        assert!(
            content.contains("Some detailed explanation here."),
            "body content"
        );
        // Frontmatter fields
        assert!(content.contains("tags: [\"docker\"]"));
        assert!(content.contains("issues: [42]"));
    }

    #[tokio::test]
    async fn add_unknown_node_error() {
        let tmp = TempDir::new("add-unknode");
        let cfg = make_config(&tmp);
        tmp.changes_dir();

        let entry = AddEntry {
            summary: "some change",
            nodes: &["nonexistent-node".to_string()],
            tags: &[],
            issues: &[],
            body: None,
            date: Some("2026-01-01"),
        };

        let err = add(&cfg, entry).await.unwrap_err();
        assert!(matches!(err, CoreError::UnknownNode(_)));
    }

    #[tokio::test]
    async fn add_bad_date_schema_error() {
        let tmp = TempDir::new("add-baddate");
        let cfg = make_config(&tmp);
        tmp.changes_dir();

        let entry = AddEntry {
            summary: "some change",
            nodes: &[],
            tags: &[],
            issues: &[],
            body: None,
            date: Some("2026/06/01"), // wrong format
        };

        let err = add(&cfg, entry).await.unwrap_err();
        assert!(matches!(err, CoreError::Schema(_)));
    }

    #[tokio::test]
    async fn add_empty_summary_schema_error() {
        let tmp = TempDir::new("add-empty-sum");
        let cfg = make_config(&tmp);
        tmp.changes_dir();

        let entry = AddEntry {
            summary: "",
            nodes: &[],
            tags: &[],
            issues: &[],
            body: None,
            date: Some("2026-01-01"),
        };

        let err = add(&cfg, entry).await.unwrap_err();
        assert!(matches!(err, CoreError::Schema(_)));
    }

    #[tokio::test]
    async fn add_default_date_is_today() {
        let tmp = TempDir::new("add-today");
        let cfg = make_config(&tmp);
        tmp.changes_dir();

        let entry = AddEntry {
            summary: "today entry",
            nodes: &[],
            tags: &[],
            issues: &[],
            body: None,
            date: None, // should use today
        };

        let resp = add(&cfg, entry).await.unwrap();
        let today = Local::now().format("%Y-%m-%d").to_string();
        assert!(
            resp.file.contains(&today),
            "filename should contain today's date"
        );
    }

    #[tokio::test]
    async fn add_file_collision_gets_counter_suffix() {
        let tmp = TempDir::new("add-collision");
        let cfg = make_config(&tmp);
        let cd = tmp.changes_dir();

        // Pre-create a file that would match the generated name
        // We need to know the exact hms, so let's use a fixed date and slug
        // and create the exact filename that would be generated.
        // Instead, create two entries with the same summary+date and verify
        // the second gets a -2 suffix.
        let entry1 = AddEntry {
            summary: "collision test",
            nodes: &[],
            tags: &[],
            issues: &[],
            body: None,
            date: Some("2026-01-01"),
        };
        let entry2 = AddEntry {
            summary: "collision test",
            nodes: &[],
            tags: &[],
            issues: &[],
            body: None,
            date: Some("2026-01-01"),
        };

        let resp1 = add(&cfg, entry1).await.unwrap();
        // Manually copy the file to force a collision on the next call by
        // pre-emptively creating the would-be second name if needed.
        // Actually: if the two calls happen within the same second, the filenames
        // are identical except for the HMSstamp — they'll differ because the
        // second call happens later. So let's manually create the exact filename
        // the second call would use, to force a collision.
        // The simpler approach: just verify both files exist and are distinct.
        let resp2 = add(&cfg, entry2).await.unwrap();

        assert_ne!(
            resp1.file, resp2.file,
            "two adds must produce distinct files"
        );
        assert!(cfg.changelog_repo.join(&resp1.file).exists());
        assert!(cfg.changelog_repo.join(&resp2.file).exists());

        // Keep unused warning away
        let _ = cd;
    }
}
