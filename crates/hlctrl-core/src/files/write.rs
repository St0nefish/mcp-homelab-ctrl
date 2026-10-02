//! Writing content back to a node: in-place writes, file creation, and
//! ownership/mode changes.
//!
//! Writes are in place — the existing file is truncated and rewritten — so the
//! inode, owner, group, mode and ACLs survive, and a single-file bind mount
//! into a container keeps working. A new file inherits its parent directory's
//! owner and group unless the caller says otherwise.
//!
//! These are the primitives; a content write goes through
//! [`crate::files::apply::commit`], which re-checks the target before writing
//! and keeps or restores its ownership and mode afterwards.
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
//! existing inode instead — `tee -- <path>`, which opens the file
//! `O_WRONLY|O_CREAT|O_TRUNC` exactly as a shell `>` redirection does — and
//! content is streamed to the remote process's stdin — never interpolated into
//! the command string — via [`SshRunner::run_remote_with_stdin`].
//!
//! # Elevation
//!
//! Every function here takes an `elevate: bool`. `false` (the default) runs
//! the operation as the SSH login user; `true` runs the same program through
//! its declared [`crate::privileges`] pattern (`sudo tee`, `sudo install`,
//! `sudo chown`, `sudo chmod`), relying on non-interactive (`NOPASSWD`) sudo
//! configured on the node — the same assumption [`crate::lock`] makes for its
//! own elevated commands. No `-n` flag is added; a node without passwordless
//! sudo simply fails the command; that failure surfaces as an ordinary
//! `HlError::Ssh`.
//!
//! Writing through `tee` keeps the grant a node needs to a file writer; an
//! elevated `sh -c` script would need an `sh` grant, which is arbitrary root
//! execution.
//!
//! # `stat` output format
//!
//! [`stat_file`] defines its own remote `stat` invocation and parses it into
//! [`FileMeta`] — `read.rs` and `list.rs` had not settled on a shared format
//! at the time this module was written. The format is
//! `stat -c '%F|%s|%Y|%U|%G|%a|%u|%g'`: file-type word, size, mtime, owner
//! name, group name, octal mode, numeric uid, numeric gid. The names are what
//! [`FileMeta`] reports; the ids ([`OwnerIds`]) are what a new file takes from
//! its parent and what [`crate::files::apply::commit`] restores, since an id
//! with no passwd or group entry has no name `chown` could take back. `stat`
//! never resolves a symlink's target here, so [`stat_file`] always
//! reports `link_target: None` — this module never needs to follow one, since
//! by the time a path reaches here [`crate::files::target`] has already
//! resolved it to a real file.

use crate::error::{HlError, Result, SshError};
use crate::files::attrs::{
    Account, AttrName, AttrRequest, AttrWarning, Group, Mode, Owner, OwnerIds,
};
use crate::files::model::{EntryKind, FileMeta};
use crate::files::target::ResolvedFile;
use crate::frag;
use crate::privileges::{CHMOD, CHOWN, ElevatedPattern, INSTALL, TEE};
use crate::remote_cmd::RemoteCmd;
use crate::ssh::SshRunner;

/// Default mode for a newly created file when the caller does not specify one.
const DEFAULT_MODE: Mode = Mode::from_bits(0o644);

/// `stat` format string: file-type word, size, mtime, owner name, group name,
/// octal mode, uid, gid, pipe-separated. See the module doc for why this
/// module defines its own rather than sharing one with `read`/`list`.
const STAT_FORMAT: &str = "%F|%s|%Y|%U|%G|%a|%u|%g";

/// How [`write_content`] treats the file it writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteMode {
    /// Truncate and rewrite an existing inode; its mode is left alone.
    InPlace,
    /// Create the file with **no** group or other permissions first, then
    /// write it.
    ///
    /// [`create_file`] applies the caller's mode in a later round trip, which
    /// would otherwise leave a window where a brand-new file sits at the
    /// umask default. For ordinary config that is harmless; for a secret it
    /// is an exposure window on the node. `install -m 600 /dev/null` makes the
    /// restrictive mode the file's initial state rather than a correction
    /// applied afterwards. (A shell `umask 077` cannot do this for an elevated
    /// write: the umask would have to cross `sudo`, whose own `umask` policy
    /// decides whether it does.) `install` also replaces a dangling symlink at
    /// the path instead of writing through it.
    Private,
}

/// Build `pattern`'s program as a command: through its declared `sudo`
/// pattern when `elevate`, otherwise as the login user.
///
/// The one seam every mutating command in this module goes through for
/// elevation, so `elevate` is handled in exactly one place.
fn maybe_elevated(
    pattern: &'static ElevatedPattern,
    elevate: bool,
) -> std::result::Result<RemoteCmd, SshError> {
    if elevate {
        Ok(pattern.cmd())
    } else {
        let mut cmd = RemoteCmd::new(pattern.program.name())?;
        for word in pattern.fixed {
            cmd = cmd.push_literal(*word);
        }
        Ok(cmd)
    }
}

/// Truncate-and-rewrite `path` on `host` with `content`, via stdin.
///
/// Shape: `tee -- <path> >/dev/null` (`sudo tee …` when elevated), preceded
/// for [`WriteMode::Private`] by `install -T -m 600 -- /dev/null <path> &&`.
/// `tee` opens the path `O_WRONLY|O_CREAT|O_TRUNC`, the same open a shell `>`
/// performs, so an existing file keeps its inode, owner, group, mode and ACLs.
/// Shared by [`write_in_place`] and [`create_file`] (attributes for a new file
/// are applied afterward by the caller).
async fn write_content(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    path: &str,
    content: &str,
    elevate: bool,
    mode: WriteMode,
) -> Result<()> {
    let tee = maybe_elevated(&TEE, elevate)?
        .push_literal(frag!("--"))
        .operand(path)?
        .push_literal(frag!(">/dev/null"));
    let cmd = match mode {
        WriteMode::InPlace => tee,
        WriteMode::Private => maybe_elevated(&INSTALL, elevate)?
            .push_literal(frag!("-T -m 600 -- /dev/null"))
            .operand(path)?
            .push_literal(frag!("&&"))
            .append(tee),
    };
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
        WriteMode::InPlace,
    )
    .await
}

/// Write a brand-new file at `resolved.path`, then apply ownership and mode.
///
/// `request.owner`/`request.group` default to the parent directory's numeric
/// uid/gid (queried via `stat`), so a parent owned by an id with no name still
/// passes its ownership on; `request.mode` defaults to [`DEFAULT_MODE`]
/// (`0644`).
///
/// # Errors
///
/// Only a failure before or of the content write is an error. Every step
/// after it — the parent `stat`, the `chown`, the `chmod` — is reported as an
/// [`AttrWarning`] instead: the
/// file exists by then, and an error would tell the caller nothing was
/// written. A failed step leaves the file private (`0600`, owned by whoever
/// wrote it) for the attributes it concerned; the other steps still run.
pub async fn create_file(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    content: &str,
    request: &AttrRequest,
    elevate: bool,
) -> Result<Vec<AttrWarning>> {
    let parent = parent_dir(&resolved.path)?;

    // Created private (`install -m 600`), then relaxed to the caller's mode
    // below — never the other way round. A new file that starts at the umask
    // default and is tightened a round trip later is readable in between,
    // which for a secret is an exposure window on the node.
    write_content(
        runner,
        &resolved.host,
        &resolved.user,
        &resolved.path,
        content,
        elevate,
        WriteMode::Private,
    )
    .await?;

    let mut warnings = Vec::new();
    let defaulted: Vec<AttrName> = [AttrName::Owner, AttrName::Group]
        .into_iter()
        .filter(|a| !request.sets(*a))
        .collect();
    let parent_ids = if defaulted.is_empty() {
        None
    } else {
        match stat_with_ids(runner, &resolved.host, &resolved.user, &parent).await {
            Ok((_, ids)) => Some(ids),
            Err(error) => {
                warnings.push(AttrWarning {
                    attrs: defaulted,
                    error,
                });
                None
            }
        }
    };

    let full = AttrRequest {
        owner: request
            .owner
            .clone()
            .or_else(|| parent_ids.map(|ids| Owner::from_id(ids.uid))),
        group: request
            .group
            .clone()
            .or_else(|| parent_ids.map(|ids| Group::from_id(ids.gid))),
        mode: Some(request.mode.unwrap_or(DEFAULT_MODE)),
    };
    warnings.extend(set_attrs_after_write(runner, resolved, &full, elevate).await);
    Ok(warnings)
}

/// [`set_attrs`] for a file whose content was just written: `chown` and
/// `chmod` run as independent steps, and a failed step becomes an
/// [`AttrWarning`] naming its attributes rather than an error, so the other
/// still runs and the caller still reports the write.
pub(crate) async fn set_attrs_after_write(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    request: &AttrRequest,
    elevate: bool,
) -> Vec<AttrWarning> {
    let mut warnings = Vec::new();
    let ownership = AttrRequest {
        owner: request.owner.clone(),
        group: request.group.clone(),
        mode: None,
    };
    if !ownership.is_empty()
        && let Err(error) = set_attrs(runner, resolved, &ownership, elevate).await
    {
        warnings.push(AttrWarning {
            attrs: ownership.names(),
            error,
        });
    }
    if let Some(mode) = request.mode {
        let chmod = AttrRequest {
            mode: Some(mode),
            ..AttrRequest::default()
        };
        if let Err(error) = set_attrs(runner, resolved, &chmod, elevate).await {
            warnings.push(AttrWarning {
                attrs: vec![AttrName::Mode],
                error,
            });
        }
    }
    warnings
}

/// Change owner, group and/or mode of `resolved`'s file; each `None` in
/// `request` is left unchanged.
///
/// Shape: `chown <owner>[:<group>] -- <path>` and/or `chmod <mode> -- <path>`
/// (each optionally elevated through its declared pattern). The values are
/// [`Owner`], [`Group`] and [`Mode`], so nothing but a validated account name,
/// a numeric id `stat` reported, or a plain octal mode reaches either command,
/// and the path is an operand
/// after `--`, per the flag-injection rule in `CLAUDE.md`.
pub async fn set_attrs(
    runner: &dyn SshRunner,
    resolved: &ResolvedFile,
    request: &AttrRequest,
    elevate: bool,
) -> Result<()> {
    let spec = match (&request.owner, &request.group) {
        (Some(o), Some(g)) => Some(format!("{o}:{g}")),
        (Some(o), None) => Some(o.to_string()),
        (None, Some(g)) => Some(format!(":{g}")),
        (None, None) => None,
    };
    if let Some(spec) = spec {
        let cmd = maybe_elevated(&CHOWN, elevate)?
            .operand(&spec)?
            .push_literal(frag!("--"))
            .operand(&resolved.path)?;
        runner
            .run_remote(&resolved.host, &resolved.user, &cmd)
            .await
            .map_err(HlError::from)?;
    }

    if let Some(mode) = request.mode {
        let cmd = maybe_elevated(&CHMOD, elevate)?
            .operand(&mode.as_octal())?
            .push_literal(frag!("--"))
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
/// Never elevated — reading metadata does not need elevation, and every caller
/// in this module that stats a path (parent-directory lookup for
/// [`create_file`]'s defaults) only needs to read, not write.
pub async fn stat_file(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    path: &str,
) -> Result<FileMeta> {
    stat_with_ids(runner, host, user, path)
        .await
        .map(|(meta, _)| meta)
}

/// [`stat_file`], with the path's numeric owner and group ids alongside.
pub(crate) async fn stat_with_ids(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    path: &str,
) -> Result<(FileMeta, OwnerIds)> {
    let cmd = RemoteCmd::new("stat")?
        .push_literal(frag!("-c"))
        .arg(STAT_FORMAT)?
        .push_literal(frag!("--"))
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

/// Parse one line of [`STAT_FORMAT`] output into a [`FileMeta`] for `path`
/// and the numeric ids.
fn parse_stat_line(path: &str, stdout: &str) -> Option<(FileMeta, OwnerIds)> {
    let line = crate::line::strip_line_ending(stdout);
    let mut fields = line.splitn(8, '|');
    let file_type = fields.next()?;
    let size: u64 = fields.next()?.parse().ok()?;
    let mtime: i64 = fields.next()?.parse().ok()?;
    let owner = fields.next()?.to_string();
    let group = fields.next()?.to_string();
    let raw_mode = fields.next()?;
    let uid: u32 = fields.next()?.parse().ok()?;
    let gid: u32 = fields.next()?.parse().ok()?;

    let kind = match file_type {
        "regular file" | "regular empty file" => EntryKind::File,
        "directory" => EntryKind::Dir,
        "symbolic link" => EntryKind::Symlink,
        _ => EntryKind::Other,
    };
    // %a never has more than 4 octal digits (setuid/gid/sticky + rwx*3); pad
    // to 4 so "644" reads the same as model.rs's documented "0644" shape.
    let mode = format!("{raw_mode:0>4}");

    Some((
        FileMeta {
            path: path.to_string(),
            kind,
            size: Some(size),
            mtime,
            owner,
            group,
            mode,
            link_target: None,
            redacted: false,
        },
        OwnerIds { uid, gid },
    ))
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

    fn req(owner: Option<&str>, group: Option<&str>, mode: Option<&str>) -> AttrRequest {
        AttrRequest::parse(owner, group, mode).expect("valid request")
    }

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

    /// A new file must be created with a restrictive mode, not created at
    /// the umask default and tightened a round trip later. For a secret that
    /// gap is an exposure window on the node between the two commands.
    #[tokio::test]
    async fn create_file_writes_with_a_private_umask() {
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("")),                                   // the write
            Ok(SshOutput::ok("directory|4096|0|root|root|755|0|0")), // parent stat
            Ok(SshOutput::ok("")),                                   // chown
            Ok(SshOutput::ok("")),                                   // chmod
        ]);
        let mut r = resolved("/fast/docker/data/app/secrets/token");
        r.exists = false;
        create_file(&mock, &r, "s3cr3t\n", &req(None, None, Some("0400")), true)
            .await
            .expect("create must succeed");

        let (_, _, cmd, _) = &mock.recorded_stdin_calls()[0];
        assert_eq!(
            cmd,
            "sudo install -T -m 600 -- /dev/null /fast/docker/data/app/secrets/token \
             && sudo tee -- /fast/docker/data/app/secrets/token >/dev/null",
            "a new file must be created private, not fixed up afterwards"
        );
    }

    /// Unelevated, the private create is the same shape without `sudo`.
    #[tokio::test]
    async fn create_file_unelevated_is_private_too() {
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("")), // the write
            Ok(SshOutput::ok("")), // chown
            Ok(SshOutput::ok("")), // chmod
        ]);
        let mut r = resolved("/fast/docker/data/app/token");
        r.exists = false;
        create_file(
            &mock,
            &r,
            "x",
            &req(Some("a"), Some("b"), Some("0400")),
            false,
        )
        .await
        .expect("create must succeed");

        let (_, _, cmd, _) = &mock.recorded_stdin_calls()[0];
        assert_eq!(
            cmd,
            "install -T -m 600 -- /dev/null /fast/docker/data/app/token \
             && tee -- /fast/docker/data/app/token >/dev/null"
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
            !cmd.contains("umask") && !cmd.contains("install") && !cmd.contains("chmod"),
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
            "tee -- /fast/docker/data/traefik/compose.yaml >/dev/null"
        );
        assert_eq!(stdin, b"services: {}\n");
    }

    #[tokio::test]
    async fn write_in_place_elevated_uses_sudo_tee() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);
        let r = resolved("/fast/docker/data/traefik/compose.yaml");
        write_in_place(&mock, &r, "x", true).await.unwrap();

        let calls = mock.recorded_stdin_calls();
        assert_eq!(
            calls[0].2,
            "sudo tee -- /fast/docker/data/traefik/compose.yaml >/dev/null"
        );
    }

    #[tokio::test]
    async fn write_in_place_command_never_uses_a_temp_file_or_mv() {
        // The whole point of this module is that the rewrite is in place.
        for elevate in [false, true] {
            let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);
            let r = resolved("/fast/docker/data/traefik/compose.yaml");
            write_in_place(&mock, &r, "x", elevate).await.unwrap();
            let cmd = &mock.recorded_stdin_calls()[0].2;
            assert!(!cmd.contains("mv"), "{cmd}");
            assert!(!cmd.contains("mktemp"), "{cmd}");
            assert!(!cmd.contains(".tmp"), "{cmd}");
            assert!(!cmd.contains("sh -c"), "{cmd}");
        }
    }

    /// A path that begins with `-` must never reach `tee` as a flag.
    #[tokio::test]
    async fn write_in_place_rejects_a_flag_shaped_path() {
        let mock = MockSshRunner::new(vec![]);
        let r = resolved("-rf");
        let err = write_in_place(&mock, &r, "x", true).await.unwrap_err();
        assert!(matches!(err, HlError::Ssh(SshError::Quote(_))), "{err:?}");
        assert!(mock.recorded_stdin_calls().is_empty());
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

    /// The parent's ownership is passed on by numeric id, not by the name
    /// `stat` printed.
    #[tokio::test]
    async fn create_file_defaults_mode_and_inherits_parent_ownership() {
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("")), // write
            Ok(SshOutput::ok(
                "directory|4096|1700000000|alice|users|755|1001|100",
            )), // stat parent
            Ok(SshOutput::ok("")), // chown
            Ok(SshOutput::ok("")), // chmod
        ]);
        let r = resolved("/fast/docker/data/traefik/new.yaml");
        let warnings = create_file(&mock, &r, "content\n", &AttrRequest::default(), false)
            .await
            .expect("create must succeed");
        assert!(warnings.is_empty(), "{warnings:?}");

        let stat_calls = mock.recorded_calls();
        // stat call is calls[0] (the write used run_remote_with_stdin, recorded
        // separately), chown is calls[1], chmod is calls[2].
        assert_eq!(
            stat_calls[0].2,
            "stat -c '%F|%s|%Y|%U|%G|%a|%u|%g' -- /fast/docker/data/traefik"
        );
        assert_eq!(
            stat_calls[1].2,
            "chown 1001:100 -- /fast/docker/data/traefik/new.yaml"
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
            &req(Some("root"), Some("root"), Some("0600")),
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
        set_attrs(&mock, &r, &req(Some("alice"), None, None), false)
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
        set_attrs(&mock, &r, &req(None, Some("docker"), None), false)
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
        set_attrs(&mock, &r, &req(None, None, Some("640")), false)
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
        set_attrs(
            &mock,
            &r,
            &req(Some("root"), Some("root"), Some("0644")),
            true,
        )
        .await
        .unwrap();
        let calls = mock.recorded_calls();
        assert_eq!(
            calls[0].2,
            "sudo chown root:root -- /fast/docker/data/traefik/compose.yaml"
        );
        assert_eq!(
            calls[1].2,
            "sudo chmod 0644 -- /fast/docker/data/traefik/compose.yaml"
        );
    }

    #[tokio::test]
    async fn set_attrs_nothing_makes_no_calls() {
        let mock = MockSshRunner::new(vec![]);
        let r = resolved("/fast/docker/data/traefik/compose.yaml");
        set_attrs(&mock, &r, &AttrRequest::default(), false)
            .await
            .unwrap();
        assert!(mock.recorded_calls().is_empty());
    }

    /// A parent owned by a uid/gid with no passwd or group entry (a
    /// container's `PUID` on a bind mount): GNU `stat` names both `UNKNOWN`,
    /// which `chown` cannot take, so the new file gets the parent's numeric
    /// ids and the placeholder never reaches a command.
    #[tokio::test]
    async fn create_file_inherits_an_unnamed_parent_owner_by_id() {
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("")), // write
            Ok(SshOutput::ok(
                "directory|4096|1|UNKNOWN|UNKNOWN|755|2000|2001",
            )), // parent stat
            Ok(SshOutput::ok("")), // chown
            Ok(SshOutput::ok("")), // chmod
        ]);
        let mut r = resolved("/fast/docker/data/traefik/new.yaml");
        r.exists = false;
        let warnings = create_file(&mock, &r, "x", &AttrRequest::default(), true)
            .await
            .expect("the content was written");
        assert!(warnings.is_empty(), "{warnings:?}");
        let calls = mock.recorded_calls();
        assert_eq!(
            calls[1].2,
            "sudo chown 2000:2001 -- /fast/docker/data/traefik/new.yaml"
        );
        assert_eq!(
            calls[2].2,
            "sudo chmod 0644 -- /fast/docker/data/traefik/new.yaml"
        );
        assert!(!calls.iter().any(|c| c.2.contains("UNKNOWN")), "{calls:?}");
    }

    /// A requested name is applied by name; only the defaulted half of the
    /// ownership comes from the parent's id.
    #[tokio::test]
    async fn create_file_mixes_a_requested_owner_with_the_parent_group_id() {
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("")), // write
            Ok(SshOutput::ok(
                "directory|4096|1|UNKNOWN|UNKNOWN|755|2000|2001",
            )), // parent stat
            Ok(SshOutput::ok("")), // chown
            Ok(SshOutput::ok("")), // chmod
        ]);
        let mut r = resolved("/fast/docker/data/traefik/new.yaml");
        r.exists = false;
        create_file(&mock, &r, "x", &req(Some("app"), None, None), false)
            .await
            .expect("the content was written");
        assert_eq!(
            mock.recorded_calls()[1].2,
            "chown app:2001 -- /fast/docker/data/traefik/new.yaml"
        );
    }

    /// Each step after the content write is independent: a failed parent
    /// `stat` and a failed `chmod` are warnings carrying their typed cause,
    /// and nothing after the write is an error.
    #[tokio::test]
    async fn create_file_reports_failures_after_the_write_as_warnings() {
        let refused = || SshError::RemoteExit {
            node: "charlie.lan".into(),
            code: 1,
            stderr: "Operation not permitted".into(),
        };
        let mock = MockSshRunner::new(vec![
            Ok(SshOutput::ok("")), // write
            Err(refused()),        // parent stat
            Err(refused()),        // chmod
        ]);
        let mut r = resolved("/fast/docker/data/traefik/new.yaml");
        r.exists = false;
        let warnings = create_file(&mock, &r, "x", &AttrRequest::default(), false)
            .await
            .expect("the content was written");
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert_eq!(warnings[0].attrs, vec![AttrName::Owner, AttrName::Group]);
        assert!(matches!(
            warnings[0].error,
            HlError::Ssh(SshError::RemoteExit { code: 1, .. })
        ));
        assert_eq!(warnings[1].attrs, vec![AttrName::Mode]);
        assert!(matches!(
            warnings[1].error,
            HlError::Ssh(SshError::RemoteExit { .. })
        ));
        // No owner or group to apply: no chown at all.
        assert!(!mock.recorded_calls().iter().any(|c| c.2.contains("chown")));
    }

    // ---- stat_file / parse_stat_line -------------------------------------------

    #[tokio::test]
    async fn stat_file_parses_a_regular_file() {
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(
            "regular file|1234|1700000000|deploy|deploy|644|1000|1000",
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
            "stat -c '%F|%s|%Y|%U|%G|%a|%u|%g' -- /fast/docker/data/traefik/compose.yaml"
        );
    }

    #[test]
    fn parse_stat_line_maps_file_types() {
        let kind = |line: &str| parse_stat_line("/p", line).unwrap().0.kind;
        assert_eq!(kind("directory|4096|1|a|b|755|1|2\n"), EntryKind::Dir);
        assert_eq!(kind("symbolic link|4|1|a|b|777|1|2"), EntryKind::Symlink);
        assert_eq!(kind("socket|0|1|a|b|755|1|2"), EntryKind::Other);
    }

    #[test]
    fn parse_stat_line_pads_short_octal_modes() {
        let (meta, _) = parse_stat_line("/p", "regular file|1|1|a|b|7|1|2").unwrap();
        assert_eq!(meta.mode, "0007");
    }

    /// The names are reported as `stat` printed them, `UNKNOWN` included;
    /// the ids come alongside.
    #[test]
    fn parse_stat_line_reads_names_and_ids() {
        let (meta, ids) =
            parse_stat_line("/p", "regular file|1|1|UNKNOWN|UNKNOWN|640|2000|2001").unwrap();
        assert_eq!(
            (meta.owner.as_str(), meta.group.as_str()),
            ("UNKNOWN", "UNKNOWN")
        );
        assert_eq!(
            ids,
            OwnerIds {
                uid: 2000,
                gid: 2001
            }
        );
    }

    #[test]
    fn parse_stat_line_rejects_malformed_output() {
        assert!(parse_stat_line("/p", "too|few|fields").is_none());
        // The six-field form without ids.
        assert!(parse_stat_line("/p", "regular file|1|1|a|b|644").is_none());
        // An id that is not a number.
        assert!(parse_stat_line("/p", "regular file|1|1|a|b|644|x|2").is_none());
        assert!(parse_stat_line("/p", "regular file|1|1|a|b|644|1|-2").is_none());
    }
}
