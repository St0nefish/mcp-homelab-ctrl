//! Plain-data result types for service file management.
//!
//! These are the wire shapes: every field here reaches an MCP response or the
//! CLI renderer, so they carry `Serialize` and are snapshot-tested in
//! `tests/wire_format.rs`. Nothing in this module performs I/O.

use hlctrl_priv::proto::types::{Kind, Stat};
use serde::{Deserialize, Serialize};

/// Largest file this layer will read or write, in bytes.
///
/// A config file that exceeds this is not something an agent should be
/// round-tripping through a tool response; the read is refused rather than
/// truncated, because a silently truncated file handed to an editing tool
/// would be written back short.
pub const MAX_FILE_BYTES: u64 = 1_048_576;

/// What a directory entry is. `Other` covers sockets, fifos and devices —
/// nothing this layer will read, but worth showing in a listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// One entry in a listing, or the metadata of a single file.
///
/// `mode` is the octal string as `stat` reports it (`0644`), not a number: it
/// is displayed far more often than it is computed, and an integer here
/// invites a decimal `644` bug at the far end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    /// Absolute path on the node.
    pub path: String,
    pub kind: EntryKind,
    /// Size in bytes. `None` (wire `null`) for a file served redacted: the
    /// real length is a secret-length oracle.
    pub size: Option<u64>,
    /// Modification time, epoch seconds.
    pub mtime: i64,
    pub owner: String,
    pub group: String,
    pub mode: String,
    /// For `EntryKind::Symlink`, the link's target as stored (not resolved).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
    /// True when the file matches an `fs_rules.redact` rule and is served masked.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redacted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListResult {
    pub node: String,
    /// The directory listed, after real-path resolution.
    pub path: String,
    pub entries: Vec<FileMeta>,
    /// How many entries the path guard hid. Naming them would leak what the
    /// guard is there to hide, so only the count is reported.
    pub hidden_count: usize,
    /// The node stopped listing at its entry or work bound: `entries` is
    /// not the whole directory.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadResult {
    pub node: String,
    /// The file read, after real-path resolution — this is the file that was
    /// opened, not the path the caller named.
    pub path: String,
    pub content: String,
    /// SHA-256 of `content`, hex-encoded. A later edit or write must present
    /// this value; see [`crate::files::edit`].
    pub sha256: String,
    pub size: u64,
    pub owner: String,
    pub group: String,
    pub mode: String,
    /// How many secret values the node replaced by `<redacted>` in
    /// `content` (the helper's file-read scrub). A read with any is no base
    /// for a write: the file tools refuse to write the file
    /// (`denied`, rule [`crate::files::read::SCRUBBED_FILE_RULE`]). Omitted when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub redactions: u32,
    /// The path is outside every project and the node-wide scrub set was
    /// incomplete: a project or an entry it needed could not be read and was
    /// skipped (logged on the node). A value it held may be in `content` in
    /// clear. Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scrub_incomplete: bool,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// The outcome of a write, an edit, or an attribute change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteResult {
    pub node: String,
    pub path: String,
    /// Unified diff of what changed. Empty for a no-op attribute change.
    pub diff: String,
    /// SHA-256 of the new content, hex-encoded — the value a subsequent edit
    /// must present, so a caller can chain edits without re-reading.
    pub sha256: String,
    pub size: u64,
    pub owner: String,
    pub group: String,
    pub mode: String,
    /// Identifier of the pre-operation snapshot taken before the write, when
    /// the node's backend supports snapshots. `None` means no snapshot exists
    /// — the write is not recoverable by rollback.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<String>,
    /// Present only when a changelog entry was attempted; mirrors the shape
    /// `homelab_compose` uses, so a changelog failure never fails the write.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changelog: Option<serde_json::Value>,
}

/// What a secret directory entry is, as the node's helper judged it from the
/// entry's kind, name and content: `env`, `file`, `private_key` or `other`.
pub use hlctrl_priv::proto::fs_ops::SecretKind;

/// One key of an env secret and its value's length in bytes as written,
/// less one pair of enclosing quotes (`value_len` is absent for a value that
/// spans several lines). Never the value.
pub use hlctrl_priv::proto::fs_ops::SecretKeyLen;

/// One secret in a service's secret directory. Deliberately carries no
/// content and no hash or fingerprint: hashing a low-entropy secret reveals
/// it. Lengths, attributes and the kind are metadata only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretEntry {
    pub name: String,
    pub exists: bool,
    /// `env` (a regular file whose name ends `.env`), `file`, `private_key`
    /// (a regular file holding a PEM private-key block) or `other` (not a
    /// regular file, or one the helper cannot read whole).
    pub kind: SecretKind,
    pub size: u64,
    pub mtime: i64,
    /// The owner's name, or the decimal uid when the node has none.
    pub owner: String,
    /// The group's name, or the decimal gid.
    pub group: String,
    /// Permission bits as four octal digits, e.g. `0400`.
    pub mode: String,
    /// For a `file` or `private_key`: the content's length in bytes less one
    /// trailing line ending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_len: Option<u64>,
    /// For an env file (a name ending `.env`): the key names it assigns, in
    /// file order, a repeated key once per assignment. Names only, never a
    /// value. Absent for any other secret, and for an env file whose keys
    /// could not be listed (see `keys_error`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<Vec<String>>,
    /// For an env file: each assignment of `keys`, in the same order, with
    /// its value's length.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_lengths: Option<Vec<SecretKeyLen>>,
    /// For an env file whose keys could not be listed: why. Never carries
    /// file content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretListResult {
    pub node: String,
    pub service: String,
    /// The secret directory itself, so the operator can see where these live.
    pub path: String,
    pub secrets: Vec<SecretEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretSetResult {
    pub node: String,
    pub service: String,
    pub name: String,
    /// The env-file key that was set, when the write was to one key of an
    /// env file rather than to a whole secret file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub path: String,
    /// Size of the whole file after the write.
    pub size: u64,
    /// `None` when the `stat` after the write failed.
    pub mtime: Option<i64>,
    /// `secret.generate` and `secret.copy`: the destination file did not
    /// exist. Absent for `secret.set`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<bool>,
    /// `secret.generate` and `secret.copy`: the destination (the whole file,
    /// or the key) already had a value, which `replace` overwrote. Absent for
    /// `secret.set`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced: Option<bool>,
    /// `secret.copy`: the secret the value was copied from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<SecretSource>,
}

/// What `secret.delete` removed: names and sizes only, never the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretDeleteResult {
    pub node: String,
    pub service: String,
    pub name: String,
    /// The env-file key whose assignment was removed; absent when the whole
    /// file was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub path: String,
    /// The file's size before the delete.
    pub size_before: u64,
    /// The env file's size after one key was removed; absent when the whole
    /// file was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

/// Where `secret.copy` read its value: names only, never the value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretSource {
    pub service: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    pub path: String,
}

/// Why a lint finding fired. The value is never reported — only that a value
/// at this key looks like a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintRule {
    /// The key name matches the secret-name pattern.
    KeyName,
    /// The value's entropy is above the threshold for its length.
    HighEntropy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintFinding {
    pub node: String,
    pub service: String,
    pub path: String,
    /// The key whose value looks like a secret. Never the value itself.
    pub key: String,
    pub rule: LintRule,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintResult {
    pub findings: Vec<LintFinding>,
    /// How many files were examined, so a clean result is distinguishable
    /// from a result that scanned nothing.
    pub scanned: usize,
}

/// Hex-encoded SHA-256 of `content` — the read-hash that edits are checked
/// against.
pub fn content_hash(content: &str) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// What a helper `Stat` reports as a file's owner: the name, or the decimal
/// uid when the node has no name for it.
pub(crate) fn stat_owner(st: &Stat) -> String {
    st.owner.clone().unwrap_or_else(|| st.uid.to_string())
}

/// As [`stat_owner`], for the group.
pub(crate) fn stat_group(st: &Stat) -> String {
    st.group.clone().unwrap_or_else(|| st.gid.to_string())
}

/// Permission bits (special bits included) as four octal digits, the form
/// [`FileMeta::mode`] documents.
pub(crate) fn mode_string(mode: u32) -> String {
    format!("{:04o}", mode & 0o7777)
}

/// Whole epoch seconds of a nanosecond timestamp, rounded down.
pub(crate) fn mtime_secs(mtime_ns: i128) -> i64 {
    i64::try_from(mtime_ns.div_euclid(1_000_000_000)).unwrap_or(i64::MAX)
}

impl From<Kind> for EntryKind {
    fn from(k: Kind) -> Self {
        match k {
            Kind::File => EntryKind::File,
            Kind::Dir => EntryKind::Dir,
            Kind::Symlink => EntryKind::Symlink,
            Kind::Other => EntryKind::Other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_hash_is_stable_hex_sha256() {
        // Known vector: SHA-256 of the empty string.
        assert_eq!(
            content_hash(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn content_hash_differs_on_trailing_newline() {
        // A trailing newline is content, not noise: an edit that adds or drops
        // one must invalidate a prior read-hash.
        assert_ne!(content_hash("a: 1"), content_hash("a: 1\n"));
    }

    #[test]
    fn mode_serializes_as_octal_string() {
        let meta = FileMeta {
            path: "/pool1/docker/data/traefik/compose.yaml".into(),
            kind: EntryKind::File,
            size: Some(42),
            mtime: 1_700_000_000,
            owner: "root".into(),
            group: "docker".into(),
            mode: "0644".into(),
            link_target: None,
            redacted: false,
        };
        let v = serde_json::to_value(&meta).expect("serialize");
        assert_eq!(v["mode"], "0644");
        assert_eq!(v["kind"], "file");
        assert!(
            v.get("link_target").is_none(),
            "absent link target must not serialize: {v}"
        );
    }
}
