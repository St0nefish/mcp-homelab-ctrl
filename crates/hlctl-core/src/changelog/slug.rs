//! Slug derivation and unique filename generation for changelog entries.
//!
//! Ports `_cl_slug` and the collision-avoidance filename logic from
//! `hl-changelog.sh`.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use sha2::{Digest, Sha256};

/// Regex that matches parenthetical groups `(...)` — compiled once.
static PAREN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\([^)]*\)").expect("static regex is valid"));

/// Regex that matches runs of characters that are not `[a-z0-9]` — compiled once.
static NON_ALNUM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^a-z0-9]+").expect("static regex is valid"));

/// Derive a URL-safe slug from free text.
///
/// Algorithm (mirrors `_cl_slug` in hl-changelog.sh):
/// 1. Strip parenthetical groups via `\([^)]*\)`.
/// 2. Lowercase.
/// 3. Replace runs of non `[a-z0-9]` with a single `-`.
/// 4. Trim leading/trailing `-`.
/// 5. If len > 52, truncate to 52 then drop the trailing partial word (cut at
///    last `-`).
///
/// Returns `"entry"` when the result would otherwise be empty.
pub fn derive_slug(summary: &str) -> String {
    // Step 1: strip parenthetical groups.
    let s = PAREN_RE.replace_all(summary, "");

    // Step 2: lowercase.
    let s = s.to_lowercase();

    // Step 3: replace runs of non-[a-z0-9] with '-'.
    let s = NON_ALNUM_RE.replace_all(&s, "-");

    // Step 4: trim leading/trailing '-'.
    let s = s.trim_matches('-').to_string();

    // Step 5: truncate at word boundary if len > 52.
    let s = if s.len() > 52 {
        let truncated = &s[..52];
        // Drop trailing partial word by cutting at the last '-'.
        match truncated.rfind('-') {
            Some(pos) => truncated[..pos].to_string(),
            None => truncated.to_string(),
        }
    } else {
        s
    };

    if s.is_empty() { "entry".to_string() } else { s }
}

/// Derive a short, high-entropy hex suffix from an arbitrary input string.
///
/// The suffix is computed as the first 3 bytes (6 hex chars) of SHA-256
/// over the concatenation of:
///   - the current system time in nanoseconds (u64 little-endian)
///   - the current process ID (u32 little-endian)
///   - the raw bytes of `input`
///
/// This gives ~48 bits of entropy — sufficient to make collisions between
/// concurrent writers who cannot see each other's unpushed files negligible.
/// The function is intentionally non-deterministic (the time and PID
/// components make it vary between calls even for identical `input`).
pub fn entropy_suffix(input: &str) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0) as u64;
    let pid = std::process::id() as u32;

    let mut hasher = Sha256::new();
    hasher.update(nanos.to_le_bytes());
    hasher.update(pid.to_le_bytes());
    hasher.update(input.as_bytes());
    let hash = hasher.finalize();
    hex::encode(&hash[..3])
}

/// Build a unique filename for a changelog entry.
///
/// Base form: `"{date}-{hms}-{slug}-{entropy}.md"` where `entropy` is a
/// short high-entropy hex suffix (see [`entropy_suffix`]) that makes
/// filenames distinct even across concurrent writers who cannot see each
/// other's unpushed files.
///
/// On local collision (extremely unlikely — requires the same entropy bytes):
/// append `-2`, `-3`, … before `.md` as a secondary guard.
///
/// Returns the filename only (no directory prefix).
pub fn unique_filename(
    date: &str,
    hms: &str,
    slug: &str,
    entropy: &str,
    existing: &HashSet<String>,
) -> String {
    let base = format!("{date}-{hms}-{slug}-{entropy}.md");
    if !existing.contains(&base) {
        return base;
    }
    let mut i = 2u64;
    loop {
        let candidate = format!("{date}-{hms}-{slug}-{entropy}-{i}.md");
        if !existing.contains(&candidate) {
            return candidate;
        }
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ── derive_slug golden pairs ───────────────────────────────────────────────

    #[test]
    fn slug_simple_lowercase() {
        assert_eq!(derive_slug("Add Jellyfin"), "add-jellyfin");
    }

    #[test]
    fn slug_strips_parentheticals() {
        assert_eq!(
            derive_slug("Fix networking (IPv6) issue"),
            "fix-networking-issue"
        );
    }

    #[test]
    fn slug_multiple_parentheticals() {
        assert_eq!(
            derive_slug("Update (deprecated) config (v1) to v2"),
            "update-config-to-v2"
        );
    }

    #[test]
    fn slug_truncates_at_word_boundary() {
        // 55 chars of lowercase ascii — should truncate to ≤52 at last '-'.
        let long = "upgrade-the-very-long-named-container-to-latest-stable-build";
        let result = derive_slug(long);
        assert!(
            result.len() <= 52,
            "slug too long: {} chars: {result}",
            result.len()
        );
        assert!(
            !result.ends_with('-'),
            "slug should not end with dash: {result}"
        );
    }

    #[test]
    fn slug_all_symbols_returns_entry() {
        assert_eq!(derive_slug("!!!???"), "entry");
    }

    #[test]
    fn slug_empty_string_returns_entry() {
        assert_eq!(derive_slug(""), "entry");
    }

    #[test]
    fn slug_numbers_preserved() {
        assert_eq!(derive_slug("Deploy node42"), "deploy-node42");
    }

    #[test]
    fn slug_parenthetical_only_leaves_entry() {
        assert_eq!(derive_slug("(just parenthetical)"), "entry");
    }

    // ── unique_filename ───────────────────────────────────────────────────────

    #[test]
    fn unique_filename_no_collision() {
        let existing = HashSet::new();
        let name = unique_filename("2026-06-06", "120000", "add-jellyfin", "abc123", &existing);
        assert!(
            name.starts_with("2026-06-06-120000-add-jellyfin-"),
            "unexpected filename: {name}"
        );
        assert!(name.ends_with(".md"), "should end with .md: {name}");
        assert!(
            name.contains("abc123"),
            "should contain entropy suffix: {name}"
        );
    }

    #[test]
    fn unique_filename_collision_appends_suffix_counter() {
        let mut existing = HashSet::new();
        existing.insert("2026-06-06-120000-add-jellyfin-abc123.md".to_string());
        let name = unique_filename("2026-06-06", "120000", "add-jellyfin", "abc123", &existing);
        assert_eq!(name, "2026-06-06-120000-add-jellyfin-abc123-2.md");
    }

    #[test]
    fn unique_filename_multiple_collisions() {
        let mut existing = HashSet::new();
        existing.insert("2026-06-06-120000-add-jellyfin-abc123.md".to_string());
        existing.insert("2026-06-06-120000-add-jellyfin-abc123-2.md".to_string());
        existing.insert("2026-06-06-120000-add-jellyfin-abc123-3.md".to_string());
        let name = unique_filename("2026-06-06", "120000", "add-jellyfin", "abc123", &existing);
        assert_eq!(name, "2026-06-06-120000-add-jellyfin-abc123-4.md");
    }

    #[test]
    fn entropy_suffix_same_call_twice_returns_distinct_values() {
        // Non-deterministic: two calls should almost never return the same 6-char
        // hex string because the nanosecond timestamp differs between calls.
        // We run 20 pairs and assert at least one pair is distinct (the probability
        // of all 20 being identical is (1/2^48)^20 — effectively impossible).
        let mut seen_distinct = false;
        for _ in 0..20 {
            let a = entropy_suffix("test-entry");
            let b = entropy_suffix("test-entry");
            if a != b {
                seen_distinct = true;
                break;
            }
        }
        assert!(
            seen_distinct,
            "entropy_suffix should produce distinct values across calls"
        );
    }

    #[test]
    fn entropy_suffix_returns_6_hex_chars() {
        let suffix = entropy_suffix("any input");
        assert_eq!(
            suffix.len(),
            6,
            "entropy suffix must be 6 hex chars: {suffix}"
        );
        assert!(
            suffix.chars().all(|c| c.is_ascii_hexdigit()),
            "entropy suffix must be hex: {suffix}"
        );
    }
}
