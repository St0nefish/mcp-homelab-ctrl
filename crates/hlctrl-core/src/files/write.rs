//! Writing content back to a node: in-place writes, file creation, and
//! ownership/mode changes.
//!
//! Writes are in place — the existing file is truncated and rewritten — so the
//! inode, owner, group, mode and ACLs survive, and a single-file bind mount
//! into a container keeps working. A new file inherits its parent directory's
//! owner and group unless the caller says otherwise.
//!
//! # Why not a temp file + rename
//!
//! The obvious "safe write" pattern — write to a sibling temp file, then
//! `rename(2)` it over the target — is deliberately **not** used here. A
//! rename swaps the directory entry to a *new* inode, which silently drops
//! whatever made the old inode special: its owner/group/mode if a caller
//! wanted to preserve them implicitly, any POSIX ACLs, and — critically — a
//! Docker bind mount of that single file into a running container, which
//! holds the old inode open and would keep serving stale content forever
//! after a rename. Every write in this module truncates and rewrites the
//! existing inode instead (`cat > "$1"`, or `sudo`'s equivalent), and content
//! is streamed to the remote process's stdin — never interpolated into the
//! command string — via [`SshRunner::run_remote_with_stdin`].
//!
//! # Elevation
//!
//! Every function here takes an `elevate: bool`. `false` (the default) runs
//! the operation as the SSH login user; `true` prefixes the command with
//! `sudo`, relying on non-interactive (`NOPASSWD`) sudo configured on the
//! node — the same assumption [`crate::lock`] makes for its own `sudo`
//! commands. No `-n` flag is added; a node without passwordless sudo simply
//! fails the command; that failure surfaces as an ordinary `HlError::Ssh`.
//!
//! # `stat` output format
//!
//! [`stat_file`] defines its own remote `stat` invocation and parses it into
//! [`FileMeta`] — `read.rs` and `list.rs` had not settled on a shared format
//! at the time this module was written. The format is
//! `stat -c '%F|%s|%Y|%U|%G|%a'`: file-type word, size, mtime, owner, group,
//! octal mode. `%a` never resolves a symlink's target, so [`stat_file`] always
//! reports `link_target: None` — this module never needs to follow one, since
//! by the time a path reaches here [`crate::files::target`] has already
//! resolved it to a real file.

use crate::error::{HlError, Result, SshError};
use crate::files::model::{EntryKind, FileMeta};
use crate::files::target::ResolvedFile;
use crate::remote_cmd::RemoteCmd;
use crate::ssh::SshRunner;

/// Default mode for a newly created file when the caller does not specify one.
const DEFAULT_MODE: &str = "0644";

/// `stat` format string: file-type word, size, mtime, owner, group, octal
/// mode, pipe-separated. See the module doc for why this module defines its
/// own rather than sharing one with `read`/`list`.
const STAT_FORMAT: &str = "%F|%s|%Y|%U|%G|%a";

/// The `sh -c` script used for every in-place write: truncate-and-rewrite the
/// existing inode via stdin. `$1` is the path, passed positionally so nothing
/// in it is interpreted as shell syntax — the same idiom
/// [`crate::files::target::RESOLVE_SCRIPT`] uses.
const WRITE_SCRIPT: &str = r#"cat > "$1""#;

/// Same write, but the file is created with **no** group or other permissions
/// in the first place.
///
/// [`create_file`] applies the caller's mode in a second round trip, which
/// leaves a window where a brand-new file sits at the shell's umask default.
/// For ordinary config that is harmless; for a secret it is an exposure
/// window on the node between the two commands. `umask 077` closes it by
/// making the restrictive mode the file's initial state rather than a
/// correction applied afterwards.
const WRITE_SCRIPT_PRIVATE: &str = r#"umask 077; cat > "$1""#;

/// Build `program`'s command, optionally prefixed with `sudo`.
///
/// The one seam every mutating command in this module goes through for
/// elevation, so `elevate` is handled in exactly one place.
fn maybe_sudo(program: &'static str, elevate: bool) -> std::result::Result<RemoteCmd, SshError> {
    if elevate {
        Ok(RemoteCmd::new("sudo")?.push_literal(program))
    } else {
        RemoteCmd::new(program)
    }
}

/// Truncate-and-rewrite `path` on `host` with `content`, via stdin.
///
/// Shape: `sh -c 'cat > "$1"' sh <path>` (or `sudo sh -c ...` when elevated).
/// Shared by [`write_in_place`] and [`create_file`] — a create is simply a
/// write to a path that does not exist yet, and `cat >` creates the file if
/// needed (attributes are applied afterward by the caller).
async fn write_content(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    path: &str,
    content: &str,
    elevate: bool,
    script: &'static str,
) -> Result<()> {
    let cmd = maybe_sudo("sh", elevate)?
        .push_literal("-c")
        .arg(script)?
        .arg("sh")?
        .operand(path)?;
    runner
        .run_remote_with_stdin(host, user, &cmd, content.as_bytes())
        .await
        .map_err(HlError::from)?;
    Ok(())
}

/// Truncate-and-rewrite `resolved`'s existing file with `content`.
///
/// For a file that does not exist yet, use [`create_file`] instead — this
/// function does not create parents or apply default attributes, both of
/// which only make sense for a brand-new file.
pub async fn write_in_place(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    content: &str,
    elevate: bool,
) -> Result<()> {
    write_content(
        runner,
        &resolved.host,
        &resolved.user,
        &resolved.path,
        content,
        elevate,
        WRITE_SCRIPT,
    )
    .await
}

/// Write a brand-new file at `resolved.path`, then apply ownership and mode.
///
/// `owner`/`group` default to the parent directory's (queried via
/// [`stat_file`]); `mode` defaults to [`DEFAULT_MODE`] (`0644`). Attributes
/// are applied only after the content is written, so a failure between the
/// two steps leaves a file with default (umask) permissions rather than none
/// at all — the caller can retry [`set_attrs`] directly without rewriting
/// content.
pub async fn create_file(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    content: &str,
    owner: Option<&str>,
    group: Option<&str>,
    mode: Option<&str>,
    elevate: bool,
) -> Result<()> {
    // Created private, then relaxed to the caller's mode below — never the
    // other way round. A new file that starts at the shell's umask default
    // and is tightened a round trip later is readable in between, which for
    // a secret is an exposure window on the node.
    write_content(
        runner,
        &resolved.host,
        &resolved.user,
        &resolved.path,
        content,
        elevate,
        WRITE_SCRIPT_PRIVATE,
    )
    .await?;

    let needs_parent_meta = owner.is_none() || group.is_none();
    let parent_meta = if needs_parent_meta {
        let parent = parent_dir(&resolved.path)?;
        Some(stat_file(runner, &resolved.host, &resolved.user, &parent).await?)
    } else {
        None
    };

    let owner_val = match owner {
        Some(o) => o.to_string(),
        None => parent_meta.as_ref().expect("queried above").owner.clone(),
    };
    let group_val = match group {
        Some(g) => g.to_string(),
        None => parent_meta.as_ref().expect("queried above").group.clone(),
    };
    let mode_val = mode.unwrap_or(DEFAULT_MODE);

    set_attrs(
        runner,
        resolved,
        Some(owner_val.as_str()),
        Some(group_val.as_str()),
        Some(mode_val),
        elevate,
    )
    .await
}

/// Change owner, group and/or mode of `resolved`'s file. Any of the three may
/// be omitted to leave it unchanged.
///
/// Shape: `chown <owner>[:<group>] -- <path>` and/or `chmod <mode> -- <path>`
/// (each optionally `sudo`-prefixed). Both commands guard the value in
/// operand position against a leading `-` and emit `--` first, per the
/// flag-injection rule in `CLAUDE.md`.
pub async fn set_attrs(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    owner: Option<&str>,
    group: Option<&str>,
    mode: Option<&str>,
    elevate: bool,
) -> Result<()> {
    if owner.is_some() || group.is_some() {
        let spec = match (owner, group) {
            (Some(o), Some(g)) => format!("{o}:{g}"),
            (Some(o), None) => o.to_string(),
            (None, Some(g)) => format!(":{g}"),
            (None, None) => unreachable!("guarded by the outer if"),
        };
        let cmd = maybe_sudo("chown", elevate)?
            .operand(&spec)?
            .push_literal("--")
            .operand(&resolved.path)?;
        runner
            .run_remote(&resolved.host, &resolved.user, &cmd)
            .await
            .map_err(HlError::from)?;
    }

    if let Some(mode) = mode {
        let cmd = maybe_sudo("chmod", elevate)?
            .operand(mode)?
            .push_literal("--")
            .operand(&resolved.path)?;
        runner
            .run_remote(&resolved.host, &resolved.user, &cmd)
            .await
            .map_err(HlError::from)?;
    }

    Ok(())
}

/// `stat` a single path on `host` and parse the result into [`FileMeta`].
///
/// Never elevated — reading metadata does not need `sudo`, and every caller
/// in this module that stats a path (parent-directory lookup for
/// [`create_file`]'s defaults) only needs to read, not write.
pub async fn stat_file(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    path: &str,
) -> Result<FileMeta> {
    let cmd = RemoteCmd::new("stat")?
        .push_literal("-c")
        .arg(STAT_FORMAT)?
        .push_literal("--")
        .operand(path)?;
    let out = runner
        .run_remote(host, user, &cmd)
        .await
        .map_err(HlError::from)?;
    parse_stat_line(path, &out.stdout).ok_or_else(|| {
        HlError::Fs(format!(
            "could not parse `stat` output for {path} on {host}: {:?}",
            out.stdout
        ))
    })
}

/// Parse one line of [`STAT_FORMAT`] output into a [`FileMeta`] for `path`.
fn parse_stat_line(path: &str, stdout: &str) -> Option<FileMeta> {
    let line = crate::line::strip_line_ending(stdout);
    let mut fields = line.splitn(6, '|');
    let file_type = fields.next()?;
    let size: u64 = fields.next()?.parse().ok()?;
    let mtime: i64 = fields.next()?.parse().ok()?;
    let owner = fields.next()?.to_string();
    let group = fields.next()?.to_string();
    let raw_mode = fields.next()?;

    let kind = match file_type {
        "regular file" | "regular empty file" => EntryKind::File,
        "directory" => EntryKind::Dir,
        "symbolic link" => EntryKind::Symlink,
        _ => EntryKind::Other,
    };
    // %a never has more than 4 octal digits (setuid/gid/sticky + rwx*3); pad
    // to 4 so "644" reads the same as model.rs's documented "0644" shape.
    let mode = format!("{raw_mode:0>4}");

    Some(FileMeta {
        path: path.to_string(),
        kind,
        size: Some(size),
        mtime,
        owner,
        group,
        mode,
        link_target: None,
        redacted: false,
    })
}

/// The parent directory of `path`, or an error if `path` has none (i.e. is
/// already root) — which should never happen for a path under a node's
/// `docker_root`.
fn parent_dir(path: &str) -> Result<String> {
    match path.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => Ok(dir.to_string()),
        Some((_, _)) => Ok("/".to_string()),
        None => Err(HlError::InvalidInput {
            message: format!("path has no parent directory: {path}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::guard::PathGuard;
    use crate::ssh::{MockSshRunner, SshOutput};

    fn resolved(path: &str) -> ResolvedFile {
        ResolvedFile {
            service: "traefik".to_string(),
            node: "charlie".to_string(),
            host: "charlie.lan".to_string(),
            user: "deploy".to_string(),
            service_dir: "/fast/docker/data/traefik".to_string(),
            path: path.to_string(),
            exists: true,
            guard: PathGuard::new(),
            docker_root: "/fast/docker/data".to_string(),
            redaction: None,
        }
    }

    // ---- write_in_place -----------------------------------------------------

    /// A new file must be created with a restrictive umask, not created at
    /// the shell default and tightened a round trip later. For a secret that
    /// gap is an exposure window on the node between the two commands.
    #[tokio::test]
    async fn create_file_writes_with_a_private_umask() {
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("")),                               // the write
            Ok(SshOutput::ok("directory|4096|0|root|root|755")), // parent stat
            Ok(SshOutput::ok("")),                               // chown
            Ok(SshOutput::ok("")),                               // chmod
        ]);
        let mut r = resolved("/fast/docker/data/app/secrets/token");
        r.exists = false;
        create_file(&mock, &r, "s3cr3t\n", None, None, Some("0400"), true)
            .await
            .expect("create must succeed");

        let (_, _, cmd, _) = &mock.recorded_stdin_calls()[0];
        assert!(
            cmd.contains("umask 077"),
            "a new file must be created private, not fixed up afterwards: {cmd}"
        );
    }

    /// The converse: an in-place rewrite must NOT set a umask. It writes to an
    /// existing inode whose mode is already whatever the operator chose, and
    /// imposing one here would be a silent permission change.
    #[tokio::test]
    async fn write_in_place_does_not_impose_a_umask() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);
        let r = resolved("/fast/docker/data/traefik/compose.yaml");
        write_in_place(&mock, &r, "services: {}\n", false)
            .await
            .expect("write must succeed");

        let (_, _, cmd, _) = &mock.recorded_stdin_calls()[0];
        assert!(
            !cmd.contains("umask"),
            "in-place writes must leave the existing mode alone: {cmd}"
        );
    }

    #[tokio::test]
    async fn write_in_place_streams_content_via_stdin() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);
        let r = resolved("/fast/docker/data/traefik/compose.yaml");
        write_in_place(&mock, &r, "services: {}\n", false)
            .await
            .expect("write must succeed");

        let calls = mock.recorded_stdin_calls();
        assert_eq!(calls.len(), 1);
        let (host, user, cmd, stdin) = &calls[0];
        assert_eq!(host, "charlie.lan");
        assert_eq!(user, "deploy");
        assert_eq!(
            cmd,
            r#"sh -c 'cat > "$1"' sh /fast/docker/data/traefik/compose.yaml"#
        );
        assert_eq!(stdin, b"services: {}\n");
    }

    #[tokio::test]
    async fn write_in_place_elevated_prefixes_sudo() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);
        let r = resolved("/fast/docker/data/traefik/compose.yaml");
        write_in_place(&mock, &r, "x", true).await.unwrap();

        let calls = mock.recorded_stdin_calls();
        assert_eq!(
            calls[0].2,
            r#"sudo sh -c 'cat > "$1"' sh /fast/docker/data/traefik/compose.yaml"#
        );
    }

    #[test]
    fn write_in_place_command_never_uses_a_temp_file_or_mv() {
        // Static assertion on the script constant itself: the whole point of
        // this module is that the rewrite is in place.
        assert!(!WRITE_SCRIPT.contains("mv"));
        assert!(!WRITE_SCRIPT.contains("mktemp"));
        assert!(!WRITE_SCRIPT.contains(".tmp"));
    }

    #[tokio::test]
    async fn write_in_place_propagates_remote_failure() {
        let mock = MockSshRunner::new(vec![Err(SshError::RemoteExit {
            node: "charlie.lan".into(),
            code: 1,
            stderr: "Permission denied".into(),
        })]);
        let r = resolved("/fast/docker/data/traefik/compose.yaml");
        let err = write_in_place(&mock, &r, "x", false).await.unwrap_err();
        match err {
            HlError::Ssh(SshError::RemoteExit { stderr, .. }) => {
                assert!(stderr.contains("Permission denied"));
            }
            other => panic!("expected HlError::Ssh(RemoteExit); got: {other:?}"),
        }
    }

    // ---- create_file ----------------------------------------------------------

    #[tokio::test]
    async fn create_file_defaults_mode_and_inherits_parent_ownership() {
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("")),                                          // write
            Ok(SshOutput::ok("directory|4096|1700000000|alice|users|755")), // stat parent
            Ok(SshOutput::ok("")),                                          // chown
            Ok(SshOutput::ok("")),                                          // chmod
        ]);
        let r = resolved("/fast/docker/data/traefik/new.yaml");
        create_file(&mock, &r, "content\n", None, None, None, false)
            .await
            .expect("create must succeed");

        let stat_calls = mock.recorded_calls();
        // stat call is calls[0] (the write used run_remote_with_stdin, recorded
        // separately), chown is calls[1], chmod is calls[2].
        assert_eq!(
            stat_calls[0].2,
            "stat -c '%F|%s|%Y|%U|%G|%a' -- /fast/docker/data/traefik"
        );
        assert_eq!(
            stat_calls[1].2,
            "chown alice:users -- /fast/docker/data/traefik/new.yaml"
        );
        assert_eq!(
            stat_calls[2].2,
            "chmod 0644 -- /fast/docker/data/traefik/new.yaml"
        );

        let stdin_calls = mock.recorded_stdin_calls();
        assert_eq!(stdin_calls[0].3, b"content\n");
    }

    #[tokio::test]
    async fn create_file_respects_explicit_owner_group_and_mode() {
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("")), // write
            Ok(SshOutput::ok("")), // chown
            Ok(SshOutput::ok("")), // chmod
        ]);
        let r = resolved("/fast/docker/data/traefik/new.yaml");
        create_file(
            &mock,
            &r,
            "content\n",
            Some("root"),
            Some("root"),
            Some("0600"),
            false,
        )
        .await
        .expect("create must succeed");

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 2, "no parent stat expected when both given");
        assert_eq!(
            calls[0].2,
            "chown root:root -- /fast/docker/data/traefik/new.yaml"
        );
        assert_eq!(
            calls[1].2,
            "chmod 0600 -- /fast/docker/data/traefik/new.yaml"
        );
    }

    // ---- set_attrs ------------------------------------------------------------

    #[tokio::test]
    async fn set_attrs_owner_only_omits_group() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);
        let r = resolved("/fast/docker/data/traefik/compose.yaml");
        set_attrs(&mock, &r, Some("alice"), None, None, false)
            .await
            .unwrap();
        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].2,
            "chown alice -- /fast/docker/data/traefik/compose.yaml"
        );
    }

    #[tokio::test]
    async fn set_attrs_group_only_uses_leading_colon() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);
        let r = resolved("/fast/docker/data/traefik/compose.yaml");
        set_attrs(&mock, &r, None, Some("docker"), None, false)
            .await
            .unwrap();
        let calls = mock.recorded_calls();
        assert_eq!(
            calls[0].2,
            "chown :docker -- /fast/docker/data/traefik/compose.yaml"
        );
    }

    #[tokio::test]
    async fn set_attrs_mode_only_skips_chown() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);
        let r = resolved("/fast/docker/data/traefik/compose.yaml");
        set_attrs(&mock, &r, None, None, Some("0640"), false)
            .await
            .unwrap();
        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].2,
            "chmod 0640 -- /fast/docker/data/traefik/compose.yaml"
        );
    }

    #[tokio::test]
    async fn set_attrs_elevated_prefixes_both_commands_with_sudo() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok("")), Ok(SshOutput::ok(""))]);
        let r = resolved("/fast/docker/data/traefik/compose.yaml");
        set_attrs(&mock, &r, Some("root"), Some("root"), Some("0644"), true)
            .await
            .unwrap();
        let calls = mock.recorded_calls();
        assert!(calls[0].2.starts_with("sudo chown"), "got: {}", calls[0].2);
        assert!(calls[1].2.starts_with("sudo chmod"), "got: {}", calls[1].2);
    }

    #[tokio::test]
    async fn set_attrs_nothing_makes_no_calls() {
        let mock = MockSshRunner::new(vec![]);
        let r = resolved("/fast/docker/data/traefik/compose.yaml");
        set_attrs(&mock, &r, None, None, None, false).await.unwrap();
        assert!(mock.recorded_calls().is_empty());
    }

    // ---- stat_file / parse_stat_line -------------------------------------------

    #[tokio::test]
    async fn stat_file_parses_a_regular_file() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(
            "regular file|1234|1700000000|deploy|deploy|644",
        ))]);
        let meta = stat_file(
            &mock,
            "charlie.lan",
            "deploy",
            "/fast/docker/data/traefik/compose.yaml",
        )
        .await
        .expect("stat must parse");

        assert_eq!(meta.kind, EntryKind::File);
        assert_eq!(meta.size, Some(1234));
        assert_eq!(meta.mtime, 1_700_000_000);
        assert_eq!(meta.owner, "deploy");
        assert_eq!(meta.group, "deploy");
        assert_eq!(meta.mode, "0644");
        assert_eq!(meta.link_target, None);

        let calls = mock.recorded_calls();
        assert_eq!(
            calls[0].2,
            "stat -c '%F|%s|%Y|%U|%G|%a' -- /fast/docker/data/traefik/compose.yaml"
        );
    }

    #[test]
    fn parse_stat_line_maps_file_types() {
        assert_eq!(
            parse_stat_line("/p", "directory|4096|1|a|b|755\n")
                .unwrap()
                .kind,
            EntryKind::Dir
        );
        assert_eq!(
            parse_stat_line("/p", "symbolic link|4|1|a|b|777")
                .unwrap()
                .kind,
            EntryKind::Symlink
        );
        assert_eq!(
            parse_stat_line("/p", "socket|0|1|a|b|755").unwrap().kind,
            EntryKind::Other
        );
    }

    #[test]
    fn parse_stat_line_pads_short_octal_modes() {
        let meta = parse_stat_line("/p", "regular file|1|1|a|b|7").unwrap();
        assert_eq!(meta.mode, "0007");
    }

    #[test]
    fn parse_stat_line_rejects_malformed_output() {
        assert!(parse_stat_line("/p", "too|few|fields").is_none());
    }
}
