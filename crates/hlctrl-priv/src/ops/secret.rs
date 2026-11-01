//! `secret.set`, `secret.env_keys`, `secret.env_set` (§8.1, §11.5).
//!
//! The target is always `<project dir>/secrets/<name>`. No value is ever
//! returned or logged: results carry stats and key names only, and the one
//! hash that leaves is `stale_read.actual` on `secret.set` (§8.1).

use std::collections::BTreeSet;
use std::os::fd::AsFd;
use std::sync::Arc;

use rustix::fs::OFlags;

use super::file::{Disclose, Written, write_cas};
use super::{Checked, Runtime, check, helper_error, schema};
use crate::env::{EnvSlot, check_env_value, env_keys, locate_env_key, splice_env_value};
use crate::floor::SECRETS_DIR;
use crate::fsops::FsOpError;
use crate::fsops::attrs::{Requested, new_object_attrs, validate_mode};
use crate::fsops::create::create_dir;
use crate::fsops::dir::read_entries;
use crate::fsops::edit::Verified;
use crate::fsops::fixed::reopen;
use crate::fsops::resolve::{Located, PATH_NOFOLLOW, RootFd, fstat, locate, open_path};
use crate::fsops::stat::kind_of;
use crate::guard::Operation;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::fs_ops::{
    SecretEnvKeys, SecretEnvKeysParams, SecretEnvKeysResult, SecretEnvSet, SecretEnvSetParams,
    SecretEnvSetResult, SecretSet, SecretSetParams, SecretSetResult,
};
use crate::proto::types::{Expect, Kind, PathRef, ProjectName, RelPath, SecretName};
use crate::server::{CallContext, Dispatcher};

/// Mode of a new `secrets/` directory (§8.1).
const SECRETS_DIR_MODE: u32 = 0o700;
/// Mode of a new secret file (§7.3).
const SECRET_FILE_MODE: u32 = 0o400;
/// Mode of a new `*.env` secret file (§7.3).
const ENV_FILE_MODE: u32 = 0o600;

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    let r = rt.clone();
    d.register::<SecretSet, _>(move |ctx, p| set(&r, ctx, p));
    let r = rt.clone();
    d.register::<SecretEnvKeys, _>(move |_ctx, p| env_keys_op(&r, p));
    let r = rt.clone();
    d.register::<SecretEnvSet, _>(move |ctx, p| env_set(&r, ctx, p));
}

/// The secret's path: `<project dir>/secrets/<name>`, checked against the
/// policy and the floor for `op`.
fn secret_path<'a>(
    rt: &'a Runtime,
    project: &ProjectName,
    name: &SecretName,
    op: Operation,
) -> Result<(Checked<'a>, PathRef), HelperError> {
    let dir = rt.projects.resolve(&rt.roots, project)?;
    let rel = dir
        .rel
        .join(SECRETS_DIR)
        .and_then(|r| r.join(name.as_str()))
        .map_err(|e| schema("name", e.to_string()))?;
    let path = PathRef {
        root: dir.root,
        rel,
    };
    let checked = check(rt, &path, op)?;
    Ok((checked, path))
}

/// Ensure `<project dir>/secrets` exists: created at 0700 with the project
/// directory's ids when missing, left untouched otherwise (§8.1).
fn ensure_secrets_dir(rt: &Runtime, c: &Checked<'_>, path: &PathRef) -> Result<(), HelperError> {
    let secrets_rel = path
        .rel
        .parent()
        .ok_or_else(|| HelperError::internal("a secret path has no parent"))?;
    let target = c
        .root
        .abs(&secrets_rel)
        .map_err(|e| helper_error(e, &c.target()))?
        .to_string();
    let located = locate(c.root, &secrets_rel).map_err(|e| helper_error(e, &target))?;
    match located.stat().map_err(|e| helper_error(e, &target))? {
        Some(st) if kind_of(st.st_mode) == Kind::Dir => Ok(()),
        Some(st) => Err(helper_error(
            match kind_of(st.st_mode) {
                Kind::Symlink => FsOpError::Symlink,
                found => FsOpError::WrongKind {
                    what: "secrets",
                    expected: "directory",
                    found,
                },
            },
            &target,
        )),
        None => {
            let parent = located
                .parent_stat()
                .map_err(|e| helper_error(e, &target))?;
            let attrs = new_object_attrs(
                &parent,
                &Requested::default(),
                true,
                SECRETS_DIR_MODE,
                &rt.accounts,
            )
            .map_err(|e| helper_error(e, &target))?;
            match create_dir(&located, attrs) {
                Ok(_) => Ok(()),
                // Raced into existence; the stat above would now find it.
                Err(FsOpError::Exists { .. }) => Ok(()),
                Err(e) => Err(helper_error(e, &target)),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// secret.set
// ---------------------------------------------------------------------------

fn set(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: SecretSetParams,
) -> Result<SecretSetResult, HelperError> {
    if let Some(m) = p.mode {
        validate_mode(m.bits(), false).map_err(|e| helper_error(e, &p.name.to_string()))?;
    }
    let (c, path) = secret_path(rt, &p.project, &p.name, Operation::Mutate)?;
    let target = c.target();
    let content = ctx.read_input(&p.content)?;
    let _scope = rt.locker.scope(ctx, &c.mutation_keys())?;
    ensure_secrets_dir(rt, &c, &path)?;
    let located = locate(c.root, &path.rel).map_err(|e| helper_error(e, &target))?;
    let requested = Requested {
        owner: p.owner.as_ref(),
        group: p.group.as_ref(),
        mode: p.mode,
    };
    let default_mode = if p.name.is_env_file() {
        ENV_FILE_MODE
    } else {
        SECRET_FILE_MODE
    };
    // §8.1: `stale_read.actual` is the one place the existing hash leaves.
    let w = write_cas(
        rt,
        &located,
        &target,
        &p.expect,
        &requested,
        Some(default_mode),
        &content,
        Disclose::Hash,
    )?;
    Ok(SecretSetResult {
        created: w.created,
        size: w.after.size,
        mtime_ns: w.after.mtime_ns,
        before: w.before,
        after: Some(w.after),
    })
}

// ---------------------------------------------------------------------------
// secret.env_keys
// ---------------------------------------------------------------------------

fn require_env_name(name: &SecretName) -> Result<(), HelperError> {
    if !name.is_env_file() {
        return Err(schema("name", "must end `.env`"));
    }
    Ok(())
}

/// Read an env secret whole as text.
fn read_env(located: &Located, target: &str) -> Result<(Verified, String), HelperError> {
    let fd = located
        .open(PATH_NOFOLLOW, "the env file")
        .map_err(|e| helper_error(e, target))?;
    let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, target))?;
    let verified =
        Verified::regular(fd, st, "the env file").map_err(|e| helper_error(e, target))?;
    let (bytes, _) = verified
        .read_all("the env file")
        .map_err(|e| helper_error(e, target))?;
    let text = String::from_utf8(bytes).map_err(|_| helper_error(FsOpError::NotUtf8, target))?;
    Ok((verified, text))
}

/// The most entries read from a project directory, and from each of its
/// `secrets` directories, by [`project_secret_env_names`]. A directory
/// holding more is an error: the names it would have yielded are unknown.
const SECRET_SCAN_MAX: usize = 4096;

/// Every key name assigned by the regular files anywhere under a `secrets`
/// directory (name in any case, as the floor matches it, at any depth) of
/// `project`'s directory: the names whose values a container's env is
/// withheld for (§8; `docker.container_detail`).
///
/// Each file is parsed as dotenv ([`env_keys`]). A file that is not UTF-8 or
/// does not parse as dotenv contributes no names: none are guessed from it.
///
/// No value leaves this function. Inside the scanned tree, any directory or
/// file that cannot be listed or read is an error, never skipped: a name
/// it would have yielded is not known, so the caller cannot tell which values
/// are safe to return. The one skip is a non-UTF-8 entry in the project
/// directory itself, which can never be named `secrets`.
pub(super) fn project_secret_env_names(
    rt: &Runtime,
    project: &ProjectName,
) -> Result<BTreeSet<String>, HelperError> {
    let dir = rt.projects.resolve(&rt.roots, project)?;
    let root = rt
        .roots
        .get(&dir.root)
        .ok_or_else(|| HelperError::internal("a resolved project's root is not in the policy"))?;
    let target = root
        .abs(&dir.rel)
        .map_err(|e| helper_error(e, dir.root.as_str()))?
        .to_string();
    let mut names = BTreeSet::new();
    for (file_target, located) in secrets_dir_entries(root, &dir.rel, &target)? {
        let bytes = read_secret_file(&located, &file_target)?;
        // A file that is not UTF-8 or not dotenv (a certificate, a raw
        // password file) yields no names; its value is still scrubbed by
        // `project_secret_values`. A key's surrounding whitespace is dropped
        // by the parser: value-level noise, not stream content.
        if let Some(keys) = String::from_utf8(bytes)
            .ok()
            .and_then(|text| env_keys(&text).ok())
        {
            names.extend(keys);
        }
    }
    Ok(names)
}

/// The content of the regular file at `located`; a symlink or other kind is
/// refused.
fn read_secret_file(located: &Located, file_target: &str) -> Result<Vec<u8>, HelperError> {
    let fd = located
        .open(PATH_NOFOLLOW, "the secret file")
        .map_err(|e| helper_error(e, file_target))?;
    let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, file_target))?;
    let verified =
        Verified::regular(fd, st, "the secret file").map_err(|e| helper_error(e, file_target))?;
    let (bytes, _) = verified
        .read_all("the secret file")
        .map_err(|e| helper_error(e, file_target))?;
    Ok(bytes)
}

/// The candidate values to scrub from a `docker.exec` of a container of
/// `project`: for every regular file anywhere under a `secrets` directory
/// of the project's directory, its whole trimmed content, each non-empty
/// trimmed line, and the unquoted text after the first `=` of each line
/// (an env file's value). Over-inclusive on purpose: a line that is not
/// secret costs only a `<redacted>` in output that prints it.
///
/// Fails closed like [`project_secret_env_names`]: a `secrets` directory
/// that cannot be listed, or a regular file in it that cannot be read, is an
/// error, since a value it holds would go out unscrubbed. Subdirectories are
/// walked; a symlink at any depth is refused.
///
/// The values stay in the helper: they are returned only to the scrubber.
pub(super) fn project_secret_values(
    rt: &Runtime,
    project: &ProjectName,
) -> Result<Vec<Vec<u8>>, HelperError> {
    // A project that is not under a policy root has no `secrets/` directory
    // this helper manages: nothing to scrub from files, as for a container
    // with no compose project at all.
    let dir = match rt.projects.resolve(&rt.roots, project) {
        Ok(dir) => dir,
        Err(e) if e.kind == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let root = rt
        .roots
        .get(&dir.root)
        .ok_or_else(|| HelperError::internal("a resolved project's root is not in the policy"))?;
    let target = root
        .abs(&dir.rel)
        .map_err(|e| helper_error(e, dir.root.as_str()))?
        .to_string();
    let mut values = Vec::new();
    for (file_target, located) in secrets_dir_entries(root, &dir.rel, &target)? {
        let bytes = read_secret_file(&located, &file_target)?;
        let is_env = file_target.to_ascii_lowercase().ends_with(".env");
        secret_candidates(&bytes, is_env, &mut values);
    }
    Ok(values)
}

/// [`project_secret_values`]' candidates for one file's `bytes`.
///
/// The file's whole content is a candidate with its surrounding whitespace
/// removed: a trailing newline is the file's, not part of the value it holds.
/// Its lines are split by the project's one line rule
/// ([`crate::line::strip_line_ending_bytes`]), each kept as the splitter
/// returns it and, where it differs, also without surrounding whitespace.
/// For an env file (`is_env`) the unquoted text after each line's first `=` is
/// a candidate too. A comment (`#`) and a PEM armor line (`-----BEGIN …-----`)
/// hold no secret and are not candidates.
fn secret_candidates(bytes: &[u8], is_env: bool, out: &mut Vec<Vec<u8>>) {
    let whole = bytes.trim_ascii();
    if whole.is_empty() {
        return;
    }
    out.push(whole.to_vec());
    for raw in bytes.split_inclusive(|&b| b == b'\n') {
        let exact = crate::line::strip_line_ending_bytes(raw);
        let line = exact.trim_ascii();
        if line.is_empty() || line.starts_with(b"#") || line.starts_with(b"-----") {
            continue;
        }
        out.push(exact.to_vec());
        if line != exact {
            out.push(line.to_vec());
        }
        // Only an env file's line is `KEY=value`; elsewhere `=` is content.
        if !is_env {
            continue;
        }
        if let Some(eq) = line.iter().position(|&b| b == b'=') {
            let value = line[eq + 1..].trim_ascii();
            let unquoted = match value {
                [q @ (b'"' | b'\''), inner @ .., end] if q == end => inner,
                _ => value,
            };
            out.push(unquoted.to_vec());
        }
    }
}

/// Every regular file anywhere under each `secrets` directory (name in any
/// case) of the project directory `rel`, as its absolute path (for errors) and
/// location. Subdirectories are walked to [`SECRET_WALK_DEPTH`] levels and
/// [`SECRET_SCAN_MAX`] files in all (more is an error); a symlink at any depth
/// is refused. The listing is what [`project_secret_env_names`] and
/// [`project_secret_values`] read.
fn secrets_dir_entries(
    root: &RootFd,
    rel: &RelPath,
    target: &str,
) -> Result<Vec<(String, Located)>, HelperError> {
    let mut entries = Vec::new();
    for secrets in read_dir_names(root, rel, target, "project", NonUtf8::Skip)? {
        if !secrets.eq_ignore_ascii_case(SECRETS_DIR) {
            continue;
        }
        let secrets_rel = rel
            .join(&secrets)
            .map_err(|e| HelperError::internal(e.to_string()))?;
        let (_, st) = open_path(root, &secrets_rel).map_err(|e| helper_error(e, target))?;
        if kind_of(st.st_mode) != Kind::Dir {
            // A `secrets` file is no env source; a symlink is refused.
            if kind_of(st.st_mode) == Kind::Symlink {
                return Err(helper_error(FsOpError::Symlink, target));
            }
            continue;
        }
        walk_secrets(root, &secrets_rel, target, 0, &mut entries)?;
    }
    Ok(entries)
}

/// The deepest `secrets` subdirectory level [`secrets_dir_entries`] walks.
const SECRET_WALK_DEPTH: usize = 16;

fn walk_secrets(
    root: &RootFd,
    dir_rel: &RelPath,
    target: &str,
    depth: usize,
    out: &mut Vec<(String, Located)>,
) -> Result<(), HelperError> {
    for file in read_dir_names(root, dir_rel, target, "secrets", NonUtf8::Fail)? {
        let file_rel = dir_rel
            .join(&file)
            .map_err(|e| HelperError::internal(e.to_string()))?;
        let file_target = root
            .abs(&file_rel)
            .map_err(|e| helper_error(e, target))?
            .to_string();
        let (_, st) = open_path(root, &file_rel).map_err(|e| helper_error(e, &file_target))?;
        match kind_of(st.st_mode) {
            Kind::Dir => {
                if depth >= SECRET_WALK_DEPTH {
                    return Err(HelperError::limit_exceeded(
                        "secrets directory depth",
                        SECRET_WALK_DEPTH as u64,
                        SECRET_WALK_DEPTH as u64 + 1,
                    )
                    .with("target", file_target));
                }
                walk_secrets(root, &file_rel, target, depth + 1, out)?;
            }
            Kind::Symlink => return Err(helper_error(FsOpError::Symlink, &file_target)),
            _ => {
                if out.len() >= SECRET_SCAN_MAX {
                    return Err(HelperError::limit_exceeded(
                        "secrets files",
                        SECRET_SCAN_MAX as u64,
                        SECRET_SCAN_MAX as u64 + 1,
                    )
                    .with("target", target));
                }
                let located = locate(root, &file_rel).map_err(|e| helper_error(e, &file_target))?;
                out.push((file_target, located));
            }
        }
    }
    Ok(())
}

/// How [`read_dir_names`] treats an entry whose name is not UTF-8.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NonUtf8 {
    /// Left out: the project directory is only searched for the name
    /// `secrets` in some case, which a non-UTF-8 name can never equal.
    Skip,
    /// An error: inside a secrets directory the entry might be an env file
    /// whose keys are unknown.
    Fail,
}

/// The UTF-8 entry names of the directory `rel` (`what` names it in an
/// error), at most [`SECRET_SCAN_MAX`]. More entries is an error; so is a
/// non-UTF-8 name unless `non_utf8` is [`NonUtf8::Skip`].
fn read_dir_names(
    root: &RootFd,
    rel: &RelPath,
    target: &str,
    what: &'static str,
    non_utf8: NonUtf8,
) -> Result<Vec<String>, HelperError> {
    let (fd, st) = open_path(root, rel).map_err(|e| helper_error(e, target))?;
    if kind_of(st.st_mode) != Kind::Dir {
        return Err(helper_error(
            FsOpError::WrongKind {
                what,
                expected: "directory",
                found: kind_of(st.st_mode),
            },
            target,
        ));
    }
    let dir =
        reopen(&fd, OFlags::RDONLY | OFlags::DIRECTORY).map_err(|e| helper_error(e, target))?;
    let entries =
        read_entries(dir.as_fd(), SECRET_SCAN_MAX).map_err(|e| helper_error(e, target))?;
    if entries.more {
        return Err(HelperError::limit_exceeded(
            "directory entries",
            SECRET_SCAN_MAX as u64,
            SECRET_SCAN_MAX as u64 + 1,
        )
        .with("target", target));
    }
    entries
        .entries
        .into_iter()
        .filter_map(|e| match e.name {
            Ok(name) => Some(Ok(name)),
            Err(_) if non_utf8 == NonUtf8::Skip => None,
            Err(_) => Some(Err(HelperError::new(
                ErrorKind::Conflict,
                format!("{target} holds an entry whose name is not UTF-8"),
            )
            .with("reason", "not_utf8"))),
        })
        .collect()
}

fn env_keys_op(rt: &Runtime, p: SecretEnvKeysParams) -> Result<SecretEnvKeysResult, HelperError> {
    require_env_name(&p.name)?;
    // The floor's read rule does not apply: only key names leave.
    let (c, path) = secret_path(rt, &p.project, &p.name, Operation::Read)?;
    let target = c.target();
    let located = locate(c.root, &path.rel).map_err(|e| helper_error(e, &target))?;
    let (_, text) = read_env(&located, &target)?;
    let keys = env_keys(&text).map_err(|e| helper_error(FsOpError::Env(e.into()), &target))?;
    Ok(SecretEnvKeysResult { keys })
}

// ---------------------------------------------------------------------------
// secret.env_set
// ---------------------------------------------------------------------------

fn env_set(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: SecretEnvSetParams,
) -> Result<SecretEnvSetResult, HelperError> {
    require_env_name(&p.name)?;
    let (c, path) = secret_path(rt, &p.project, &p.name, Operation::Mutate)?;
    let target = c.target();
    let value = ctx.read_input(&p.value)?;
    let value = String::from_utf8(value).map_err(|_| helper_error(FsOpError::NotUtf8, &target))?;
    check_env_value(&p.key, &value).map_err(|e| helper_error(FsOpError::Env(e), &target))?;
    let _scope = rt.locker.scope(ctx, &c.mutation_keys())?;
    ensure_secrets_dir(rt, &c, &path)?;
    let located = locate(c.root, &path.rel).map_err(|e| helper_error(e, &target))?;
    let requested = Requested {
        owner: p.owner.as_ref(),
        group: p.group.as_ref(),
        mode: None,
    };
    match located.stat().map_err(|e| helper_error(e, &target))? {
        None => {
            let content = splice_env_value("", &EnvSlot::Append, &p.key, &value);
            // No hash ever leaves this op: a race on the name is `conflict`.
            let w: Written = write_cas(
                rt,
                &located,
                &target,
                &Expect::Absent,
                &requested,
                Some(ENV_FILE_MODE),
                content.as_bytes(),
                Disclose::Never,
            )?;
            Ok(SecretEnvSetResult {
                created: true,
                replaced: false,
                before: None,
                after: Some(w.after),
            })
        }
        Some(_) => {
            if !requested.is_empty() {
                return Err(schema(
                    "owner",
                    "owner and group apply to a create only; the env file exists",
                ));
            }
            let (verified, text) = read_env(&located, &target)?;
            verified
                .refuse_setid()
                .map_err(|e| helper_error(e, &target))?;
            let slot = locate_env_key(&text, &p.key)
                .map_err(|e| helper_error(FsOpError::Env(e), &target))?;
            let replaced = matches!(slot, EnvSlot::Replace(_));
            let content = splice_env_value(&text, &slot, &p.key, &value);
            let after = verified
                .write(content.as_bytes())
                .map_err(|e| helper_error(e, &target))?;
            Ok(SecretEnvSetResult {
                created: false,
                replaced,
                before: Some(rt.stat(&verified.st)),
                after: Some(rt.stat(&after)),
            })
        }
    }
}
