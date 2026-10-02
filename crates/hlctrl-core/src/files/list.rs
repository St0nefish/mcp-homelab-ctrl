//! Directory enumeration under a service directory.
//!
//! Guard-denied entries are hidden and counted rather than reported, per the
//! per-operation denial semantics in `operation-safety-architecture.md` §8:
//! naming what was hidden leaks it.
//!
//! One `find -P` round trip lists everything up to `depth` levels below the
//! target directory. `-P` means a symlink is reported as itself and never
//! followed or recursed through. Every entry is then re-checked against the
//! guard and the secret-read floor before it is admitted — the directory
//! itself having cleared them at resolve time is not enough, because a
//! descendant can be blocked independently of its parent.

use crate::error::{HlError, Result};
use crate::files::model::{EntryKind, FileMeta, ListResult};
use crate::files::target::{self, ResolvedFile};
use crate::frag;
use crate::fs::guard::Operation;
use crate::remote_cmd::RemoteCmd;
use crate::ssh::SshRunner;

/// Listing depth when the caller does not name one: immediate children only.
const DEFAULT_DEPTH: u32 = 1;

/// Largest depth a caller may request, clamped rather than rejected.
///
/// `find -maxdepth` with no bound turns a single listing into a full
/// recursive walk of an arbitrarily large service directory. A listing is
/// meant to be a bounded, interactive operation, not a way to dump an entire
/// tree; 8 is generous for the compose-project layouts this module is scoped
/// to (config, a handful of subdirectories, one or two levels of
/// per-container data) without being a de facto "list everything".
const MAX_DEPTH: u32 = 8;

/// Row field separator for [`FIND_FORMAT`]: the ASCII Unit Separator.
///
/// Chosen for the same reason `compose_read`'s `docker ps` row parsing uses
/// it — vanishingly unlikely to appear in real data — not because it is
/// guaranteed absent. A path containing this byte, or a literal newline
/// (which `str::lines()` cannot see past), will misparse. That is an
/// accepted limitation shared by every line-oriented lister in this
/// codebase, not something new here. The two free-text fields (`path`, the
/// symlink target) are placed last in [`FIND_FORMAT`] so a collision does the
/// least damage: every field before them is numeric or an unquoted user/group
/// name, none of which can contain the separator.
const FIELD_SEP: char = '\u{1f}';

/// `find -printf` format: type, size, mtime (seconds since epoch, with a
/// fractional part this module discards), owner, group, permission bits
/// (unpadded; zero-padded to 4 digits by [`parse_row`]), path, symlink target
/// (empty when the entry is not a symlink).
const FIND_FORMAT: &str = "%y\u{1f}%s\u{1f}%T@\u{1f}%u\u{1f}%g\u{1f}%m\u{1f}%p\u{1f}%l\n";

/// List `resolved`'s directory, `depth` levels deep (default 1, clamped to
/// [`MAX_DEPTH`]). The directory itself is excluded (`-mindepth 1`).
pub async fn list_dir(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    depth: Option<u32>,
) -> Result<ListResult> {
    let depth = depth.unwrap_or(DEFAULT_DEPTH).clamp(1, MAX_DEPTH);

    let cmd = RemoteCmd::new("find")?
        .push_literal(frag!("-P"))
        .operand(&resolved.path)?
        .push_literal(frag!("-mindepth 1 -maxdepth"))
        .arg(&depth.to_string())?
        .push_literal(frag!("-printf"))
        .arg(FIND_FORMAT)?;
    let out = runner
        .run_remote(&resolved.host, &resolved.user, &cmd)
        .await?;

    let mut entries = Vec::new();
    let mut hidden_count = 0usize;

    for row in out.stdout.lines() {
        if row.is_empty() {
            continue;
        }
        let raw = parse_row(row)
            .ok_or_else(|| HlError::Fs(format!("could not parse find row: {row:?}")))?;

        let hidden = crate::files::secrets::read_denied(&raw.path).is_some()
            || target::check_path(
                &resolved.guard,
                &resolved.docker_root,
                &raw.path,
                Operation::Enumerate,
            )
            .is_err();
        if hidden {
            hidden_count += 1;
            continue;
        }

        // A redacted file's real length would let a caller test a guessed
        // secret, so the size is withheld and the entry flagged.
        let redacted = crate::fs::path::NormPath::parse(&raw.path)
            .ok()
            .is_some_and(|norm| resolved.guard.redaction_for(&norm).is_some());

        entries.push(FileMeta {
            path: raw.path,
            kind: raw.kind,
            size: (!redacted).then_some(raw.size),
            redacted,
            mtime: raw.mtime,
            owner: raw.owner,
            group: raw.group,
            mode: raw.mode,
            link_target: raw.link_target,
        });
    }

    Ok(ListResult {
        node: resolved.node.clone(),
        path: resolved.path.clone(),
        entries,
        hidden_count,
    })
}

/// One parsed [`FIND_FORMAT`] row, before the guard has seen it.
struct RawEntry {
    kind: EntryKind,
    size: u64,
    mtime: i64,
    owner: String,
    group: String,
    mode: String,
    path: String,
    link_target: Option<String>,
}

/// Parse one `\u{1f}`-separated [`FIND_FORMAT`] row. `row` is a line from
/// `str::lines()` and is not re-trimmed — a trailing space in `path` is data.
fn parse_row(row: &str) -> Option<RawEntry> {
    let mut parts = row.splitn(8, FIELD_SEP);
    let kind_char = parts.next()?;
    let size = parts.next()?.parse::<u64>().ok()?;
    let mtime_raw = parts.next()?;
    let owner = parts.next()?.to_string();
    let group = parts.next()?.to_string();
    let mode_raw = parts.next()?;
    let path = parts.next()?.to_string();
    let link_raw = parts.next().unwrap_or("");

    if path.is_empty() {
        return None;
    }

    // `%T@` is a float ("1700000000.0000000000"); only whole seconds matter.
    let mtime = mtime_raw.split('.').next()?.parse::<i64>().ok()?;
    let mode = format!("{mode_raw:0>4}");

    let kind = match kind_char {
        "f" => EntryKind::File,
        "d" => EntryKind::Dir,
        "l" => EntryKind::Symlink,
        _ => EntryKind::Other,
    };
    let link_target =
        (kind == EntryKind::Symlink && !link_raw.is_empty()).then(|| link_raw.to_string());

    Some(RawEntry {
        kind,
        size,
        mtime,
        owner,
        group,
        mode,
        path,
        link_target,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::guard::{Namespace, PathGuard, PathGuardBuilder};
    use crate::ssh::{MockSshRunner, SshOutput};

    fn guard() -> PathGuard {
        PathGuardBuilder::new()
            .allow_literal(Namespace::Path, "/fast/docker/data")
            .expect("allow")
            .block_literal(Namespace::Path, "/fast/docker/data/web/blocked")
            .expect("block")
            .build()
    }

    fn resolved(path: &str) -> ResolvedFile {
        ResolvedFile {
            service: "web".to_string(),
            node: "nodeA".to_string(),
            host: "nodea.host".to_string(),
            user: "deploy".to_string(),
            service_dir: "/fast/docker/data/web".to_string(),
            path: path.to_string(),
            exists: true,
            guard: guard(),
            docker_root: "/fast/docker/data".to_string(),
            redaction: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn row(
        kind: &str,
        size: u64,
        mtime: &str,
        owner: &str,
        group: &str,
        mode: &str,
        path: &str,
        link: &str,
    ) -> String {
        [
            kind,
            &size.to_string(),
            mtime,
            owner,
            group,
            mode,
            path,
            link,
        ]
        .join(&FIELD_SEP.to_string())
    }

    #[tokio::test]
    async fn listing_parses_entries_including_a_path_with_a_space() {
        let stdout = [
            row(
                "f",
                100,
                "1700000000.0",
                "deploy",
                "docker",
                "644",
                "/fast/docker/data/web/compose.yaml",
                "",
            ),
            row(
                "d",
                4096,
                "1700000001.0",
                "deploy",
                "docker",
                "755",
                "/fast/docker/data/web/config dir",
                "",
            ),
        ]
        .join("\n");
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(&stdout))]);
        let r = resolved("/fast/docker/data/web");

        let result = list_dir(&mock, &r, None).await.expect("list must succeed");

        assert_eq!(result.node, "nodeA");
        assert_eq!(result.path, "/fast/docker/data/web");
        assert_eq!(result.hidden_count, 0);
        assert_eq!(result.entries.len(), 2);

        let compose = &result.entries[0];
        assert_eq!(compose.path, "/fast/docker/data/web/compose.yaml");
        assert_eq!(compose.kind, EntryKind::File);
        assert_eq!(compose.size, Some(100));
        assert_eq!(compose.mtime, 1_700_000_000);
        assert_eq!(compose.owner, "deploy");
        assert_eq!(compose.group, "docker");
        assert_eq!(compose.mode, "0644");
        assert_eq!(compose.link_target, None);

        let dir_entry = &result.entries[1];
        assert_eq!(dir_entry.path, "/fast/docker/data/web/config dir");
        assert_eq!(dir_entry.kind, EntryKind::Dir);
        assert_eq!(dir_entry.mode, "0755");
    }

    #[tokio::test]
    async fn symlink_entries_carry_their_target() {
        let stdout = row(
            "l",
            10,
            "1700000000.0",
            "deploy",
            "docker",
            "777",
            "/fast/docker/data/web/link",
            "compose.yaml",
        );
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(&stdout))]);
        let r = resolved("/fast/docker/data/web");

        let result = list_dir(&mock, &r, None).await.expect("list must succeed");

        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].kind, EntryKind::Symlink);
        assert_eq!(
            result.entries[0].link_target.as_deref(),
            Some("compose.yaml")
        );
    }

    #[tokio::test]
    async fn guard_denied_entry_is_hidden_and_counted() {
        let stdout = [
            row(
                "f",
                1,
                "1700000000.0",
                "deploy",
                "docker",
                "600",
                "/fast/docker/data/web/blocked/token",
                "",
            ),
            row(
                "f",
                2,
                "1700000000.0",
                "deploy",
                "docker",
                "644",
                "/fast/docker/data/web/ok.yaml",
                "",
            ),
        ]
        .join("\n");
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(&stdout))]);
        let r = resolved("/fast/docker/data/web");

        let result = list_dir(&mock, &r, None).await.expect("list must succeed");

        assert_eq!(result.hidden_count, 1);
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].path, "/fast/docker/data/web/ok.yaml");
    }

    #[tokio::test]
    async fn snapshot_directories_and_their_contents_are_hidden() {
        let entry =
            |kind: &str, path: &str| row(kind, 1, "1700000000.0", "d", "d", "644", path, "");
        let stdout = [
            entry("d", "/fast/docker/data/web/.zfs"),
            entry("f", "/fast/docker/data/web/.zfs/snapshot/s1/config.yml"),
            entry("d", "/fast/docker/data/web/.snapshots"),
            entry(
                "f",
                "/fast/docker/data/web/.snapshots/1/snapshot/config.yml",
            ),
            entry("f", "/fast/docker/data/web/config.yml"),
        ]
        .join("\n");
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(&stdout))]);
        let r = resolved("/fast/docker/data/web");

        let result = list_dir(&mock, &r, None).await.expect("list must succeed");

        assert_eq!(result.hidden_count, 4);
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].path, "/fast/docker/data/web/config.yml");
    }

    #[tokio::test]
    async fn secret_directory_entry_is_hidden() {
        let stdout = [
            row(
                "f",
                1,
                "1700000000.0",
                "deploy",
                "docker",
                "600",
                "/fast/docker/data/web/secrets/pg-pass",
                "",
            ),
            row(
                "f",
                2,
                "1700000000.0",
                "deploy",
                "docker",
                "644",
                "/fast/docker/data/web/compose.yaml",
                "",
            ),
        ]
        .join("\n");
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(&stdout))]);
        let r = resolved("/fast/docker/data/web");

        let result = list_dir(&mock, &r, None).await.expect("list must succeed");

        assert_eq!(result.hidden_count, 1);
        assert_eq!(result.entries.len(), 1);
        assert_eq!(
            result.entries[0].path,
            "/fast/docker/data/web/compose.yaml"
        );
    }

    #[tokio::test]
    async fn redacted_entry_hides_size_and_is_flagged() {
        let stdout = [
            row(
                "f",
                1234,
                "1700000000.0",
                "deploy",
                "docker",
                "644",
                "/fast/docker/data/web/app.env",
                "",
            ),
            row(
                "f",
                56,
                "1700000000.0",
                "deploy",
                "docker",
                "644",
                "/fast/docker/data/web/ok.yaml",
                "",
            ),
        ]
        .join("\n");
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(&stdout))]);
        let mut r = resolved("/fast/docker/data/web");
        let inv = crate::inventory::Inventory::from_str(
            "nodes:\n    n:\n        ssh_host: h\n        ssh_user: u\n        docker_root: /fast/docker/data\n        zfs: false\n        enabled: true\n        fs_rules:\n            redact:\n                - path: /fast/docker/data/web/app.env\n",
        )
        .unwrap();
        r.guard = inv.get("n").unwrap().path_guard().unwrap();

        let result = list_dir(&mock, &r, None).await.expect("list must succeed");

        assert_eq!(result.entries[0].size, None);
        assert!(result.entries[0].redacted);
        assert_eq!(result.entries[1].size, Some(56));
        assert!(!result.entries[1].redacted);
        let json = serde_json::to_value(&result.entries[0]).unwrap();
        assert!(json["size"].is_null());
        assert_eq!(json["redacted"], true);
        assert!(
            serde_json::to_value(&result.entries[1])
                .unwrap()
                .get("redacted")
                .is_none()
        );
    }

    #[tokio::test]
    async fn depth_is_capped() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);
        let r = resolved("/fast/docker/data/web");

        list_dir(&mock, &r, Some(1000))
            .await
            .expect("list must succeed");

        let calls = mock.recorded_calls();
        assert!(
            calls[0].2.contains(&format!("-maxdepth {MAX_DEPTH}")),
            "depth must be clamped to the cap; got: {}",
            calls[0].2
        );
        assert!(
            !calls[0].2.contains("-maxdepth 1000"),
            "the requested depth must not reach the command; got: {}",
            calls[0].2
        );
    }

    /// Pins the exact shape of the `find` command. Quoting is computed
    /// through the real `shell_quote`, not hand-typed, so this test does not
    /// depend on shlex's exact quoting style — only on the argument order
    /// and structure.
    #[tokio::test]
    async fn rendered_find_command_is_pinned() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);
        let r = resolved("/fast/docker/data/web");

        list_dir(&mock, &r, Some(3))
            .await
            .expect("list must succeed");

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 1);

        let quoted_path = crate::ssh::shell_quote(&r.path).unwrap();
        let quoted_format = crate::ssh::shell_quote(FIND_FORMAT).unwrap();
        assert_eq!(
            calls[0].2,
            format!("find -P {quoted_path} -mindepth 1 -maxdepth 3 -printf {quoted_format}")
        );
    }
}
