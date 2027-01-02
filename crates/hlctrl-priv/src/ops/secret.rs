//! `secret.set`, `secret.env_keys`, `secret.env_set`, `secret.generate`,
//! `secret.copy`, `secret.list`, `secret.delete` (§8.1, §11.5).
//!
//! The target is always `<project dir>/secrets/<name>`. No value is ever
//! returned or logged: results carry stats and key names only, and the one
//! hash that leaves is `stale_read.actual` on `secret.set` (§8.1).
//! `secret.generate` draws its value here and `secret.copy` reads its value
//! here, so neither value ever crosses the wire. `secret.list` reads each
//! file only to report its kind and lengths, and `secret.delete` removes a
//! file or one env key without reading anything out.

use super::caller::Caller;
use std::collections::BTreeSet;
use std::os::fd::AsFd;
use std::sync::Arc;

use rustix::fs::OFlags;

use super::file::{Disclose, Written, write_cas};
use super::{Checked, Runtime, check, conflict, helper_error, schema};
use crate::env::{
    EnvForm, EnvKey, EnvSlot, check_env_value, env_keys, env_value_lens, locate_env_key,
    splice_env_value,
};
use crate::exec::scrub::{SCRUB_MIN_LEN, SCRUB_VALUES_MAX};
use crate::floor::{SECRETS_DIR, holds_private_key, is_key_file_name};
use crate::fsops::FsOpError;
use crate::fsops::attrs::{Requested, new_object_attrs, validate_mode};
use crate::fsops::create::create_dir;
use crate::fsops::dir::{read_entries, unlink};
use crate::fsops::edit::Verified;
use crate::fsops::fixed::reopen;
use crate::fsops::resolve::{Located, PATH_NOFOLLOW, RootFd, fstat, locate, open_path};
use crate::fsops::stat::{kind_of, same_inode};
use crate::guard::Operation;
use crate::lock::KeySet;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::fs_ops::{
    SecretAlphabet, SecretBytes, SecretCopy, SecretCopyParams, SecretDelete, SecretDeleteParams,
    SecretDirEnsure, SecretDirEnsureParams, SecretDirEnsureResult, SecretEnvKeys,
    SecretEnvKeysParams, SecretEnvKeysResult, SecretEnvSet, SecretEnvSetParams, SecretEnvSetResult,
    SecretGenerate, SecretGenerateParams, SecretInfo, SecretKeyLen, SecretKind, SecretList,
    SecretListParams, SecretListResult, SecretPutResult, SecretSet, SecretSetParams,
    SecretSetResult,
};
use crate::proto::types::{Expect, Kind, Mutated, PathRef, ProjectName, RelPath, SecretName};
use crate::server::{CallContext, Dispatcher};

/// Mode of a new `secrets/` directory (§8.1).
const SECRETS_DIR_MODE: u32 = 0o700;
/// Mode of a new secret file (§7.3).
const SECRET_FILE_MODE: u32 = 0o400;
/// Mode of a new `*.env` secret file (§7.3).
const ENV_FILE_MODE: u32 = 0o600;

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    // A tenant reaches only its own projects' secrets (`tenant_scope`), both
    // ends of a copy, checked before any path is resolved.
    let r = rt.clone();
    d.register::<SecretSet, _>(move |ctx, p| {
        Caller::of(&p.role).require_project(&p.project)?;
        set(&r, ctx, p)
    });
    let r = rt.clone();
    d.register::<SecretEnvKeys, _>(move |_ctx, p| {
        Caller::of(&p.role).require_project(&p.project)?;
        env_keys_op(&r, p)
    });
    let r = rt.clone();
    d.register::<SecretEnvSet, _>(move |ctx, p| {
        Caller::of(&p.role).require_project(&p.project)?;
        env_set(&r, ctx, p)
    });
    let r = rt.clone();
    d.register::<SecretGenerate, _>(move |ctx, p| {
        Caller::of(&p.role).require_project(&p.project)?;
        generate(&r, ctx, p)
    });
    let r = rt.clone();
    d.register::<SecretCopy, _>(move |ctx, p| {
        let caller = Caller::of(&p.role);
        caller.require_project(&p.from.project)?;
        caller.require_project(&p.to.project)?;
        copy(&r, ctx, p)
    });
    let r = rt.clone();
    d.register::<SecretDirEnsure, _>(move |ctx, p| {
        Caller::of(&p.role).require_project(&p.project)?;
        dir_ensure(&r, ctx, p)
    });
    let r = rt.clone();
    d.register::<SecretList, _>(move |_ctx, p| {
        Caller::of(&p.role).require_project(&p.project)?;
        list(&r, p)
    });
    let r = rt.clone();
    d.register::<SecretDelete, _>(move |ctx, p| {
        Caller::of(&p.role).require_project(&p.project)?;
        delete(&r, ctx, p)
    });
}

/// The secret's path: `<project dir>/secrets/<name>`, checked against the
/// policy and the floor for `op`.
fn secret_path<'a>(
    rt: &'a Runtime,
    project: &ProjectName,
    name: &SecretName,
    op: Operation,
    caller: &Caller,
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
    let checked = check(rt, &path, op, caller)?;
    Ok((checked, path))
}

/// The secret `name` of `project`, for an admin's op that has no role of this
/// module's.
pub(super) fn project_secret<'a>(
    rt: &'a Runtime,
    project: &ProjectName,
    name: &SecretName,
    op: Operation,
) -> Result<Checked<'a>, HelperError> {
    secret_path(rt, project, name, op, &Caller::Admin).map(|(c, _)| c)
}

/// Ensure the `secrets` directory of the secret `c` exists.
fn ensure_secrets_dir(rt: &Runtime, c: &Checked<'_>) -> Result<(), HelperError> {
    let secrets_rel = c
        .rel
        .parent()
        .ok_or_else(|| HelperError::internal("a secret path has no parent"))?;
    ensure_secrets_dir_at(rt, c, &secrets_rel).map(drop)
}

/// Ensure the `secrets` directory at `secrets_rel` beneath `c`'s root
/// exists: created at 0700 with the project directory's ids when missing
/// (`true`), left untouched otherwise (§8.1).
fn ensure_secrets_dir_at(
    rt: &Runtime,
    c: &Checked<'_>,
    secrets_rel: &RelPath,
) -> Result<bool, HelperError> {
    let target = c
        .root
        .abs(secrets_rel)
        .map_err(|e| helper_error(e, &c.target()))?
        .to_string();
    let located = locate(c.root, secrets_rel).map_err(|e| helper_error(e, &target))?;
    match located.stat().map_err(|e| helper_error(e, &target))? {
        Some(st) if kind_of(st.st_mode) == Kind::Dir => Ok(false),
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
                Ok(_) => Ok(true),
                // Raced into existence; the stat above would now find it.
                Err(FsOpError::Exists { .. }) => Ok(false),
                Err(e) => Err(helper_error(e, &target)),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// secret.dir_ensure
// ---------------------------------------------------------------------------

/// `secret.dir_ensure`: the project's `secrets/` directory, created when
/// missing, under the project's EX lock.
fn dir_ensure(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: SecretDirEnsureParams,
) -> Result<SecretDirEnsureResult, HelperError> {
    let caller = Caller::of(&p.role);
    let dir = rt.projects.resolve(&rt.roots, &p.project)?;
    let rel = dir
        .rel
        .join(SECRETS_DIR)
        .map_err(|e| schema("project", e.to_string()))?;
    let path = PathRef {
        root: dir.root,
        rel,
    };
    let c = check(rt, &path, Operation::Mutate, &caller)?;
    let _scope = rt.locker.scope(ctx, &c.mutation_keys())?;
    let created = ensure_secrets_dir_at(rt, &c, &path.rel)?;
    Ok(SecretDirEnsureResult {
        path: c.target(),
        created,
    })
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
    let (c, path) = secret_path(
        rt,
        &p.project,
        &p.name,
        Operation::Mutate,
        &Caller::of(&p.role),
    )?;
    let target = c.target();
    let content = ctx.read_input(&p.content)?;
    let _scope = rt.locker.scope(ctx, &c.mutation_keys())?;
    ensure_secrets_dir(rt, &c)?;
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

pub(super) fn require_env_name(name: &SecretName) -> Result<(), HelperError> {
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
/// `secrets` directories, by [`scan_project_secrets`]. A top-level directory
/// holding more is an error; a nested one is skipped.
pub(super) const SECRET_SCAN_MAX: usize = 4096;

/// The deepest `secrets` subdirectory level [`scan_project_secrets`] walks.
pub(super) const SECRET_WALK_DEPTH: usize = 16;

/// What one walk of a project's `secrets` trees yields: the values to scrub
/// from `docker.exec` output and the env names `docker.container_detail`
/// withholds (§8, §10.5). One read of every file serves both.
///
/// Entries *directly* in a `secrets` directory are strict: one that cannot be
/// read (a symlink, a special file, an oversized file, an unreadable one)
/// leaves [`values_error`](Self::values_error) set, since a value it holds
/// would go out unscrubbed, and, when its name ends `.env`, makes the names
/// unknown. Entries in *subdirectories* are best-effort for scrubbing: one
/// that cannot be read, or that is past the depth or file caps, is skipped
/// with a warning. The names stay fail-closed: a skipped `*.env` entry (or a
/// cap hit, or an unlistable subdirectory, which might hold one) makes them
/// unknown.
pub(super) struct SecretScan {
    /// Candidate values (see [`secret_candidates`]) of every file read.
    pub values: Vec<Vec<u8>>,
    /// Every key name assigned by the files read, or `None` when it cannot be
    /// established: some `*.env` file (suffix in any case) is not UTF-8, does
    /// not parse as dotenv, or could not be read, or the walk was cut short.
    /// A file without the `.env` suffix that is not dotenv contributes no
    /// names. Never a value.
    pub names: Option<BTreeSet<String>>,
    /// The first failure of an entry directly in a `secrets` directory, which
    /// makes the scrub values incomplete.
    pub values_error: Option<HelperError>,
}

impl SecretScan {
    /// A project with nothing to scan.
    pub(super) fn empty() -> Self {
        Self {
            values: Vec::new(),
            names: Some(BTreeSet::new()),
            values_error: None,
        }
    }
}

/// Walk every `secrets` directory (name in any case, as the floor matches it)
/// of `project`'s directory once, reading each regular file at any depth,
/// and then those of every ancestor project's directory
/// ([`crate::compose::project::ancestors`]: a known project whose directory
/// is a strict ancestor of its own beneath the same top-level directory),
/// each its own scan: the project's own first. Those are the directories the bind check admits
/// a delivery from, so they are read as strictly as the project's own.
///
/// `None` when the project does not resolve (it is outside every policy root,
/// so there is no `secrets` directory this helper manages).
///
/// # Errors
///
/// Resolution failed other than as not found, or a directory that must be
/// listed (the project directory or an ancestor project's, a `secrets`
/// directory, a top-level entry's parent) cannot be, so nothing is known. A
/// `not_found` from the project's own listing is an error here, not `None`:
/// the project was resolved. An ancestor project's directory gone since the
/// enumeration holds nothing.
pub(super) fn scan_project_secrets(
    rt: &Runtime,
    project: &ProjectName,
) -> Result<Option<Vec<SecretScan>>, HelperError> {
    let (dir, ancestors) = match rt.projects.resolve_ancestors(&rt.roots, project) {
        Ok(found) => found,
        Err(e) if e.kind == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let root = rt
        .roots
        .get(&dir.root)
        .ok_or_else(|| HelperError::internal("a resolved project's root is not in the policy"))?;
    let target_of = |rel: &RelPath| {
        root.abs(rel)
            .map(|p| p.to_string())
            .map_err(|e| helper_error(e, dir.root.as_str()))
    };
    let mut scans = vec![scan_dir_secrets(root, &dir.rel, &target_of(&dir.rel)?)?];
    // The ancestor projects, whose `secrets/` the bind check admits a
    // delivery from: read as strictly as the project's own. A directory gone
    // between the enumeration and the scan holds nothing.
    for rel in &ancestors {
        match scan_dir_secrets(root, rel, &target_of(rel)?) {
            Ok(scan) => scans.push(scan),
            Err(e) if e.kind == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(Some(scans))
}

/// [`scan_project_secrets`] for the directory `dir_rel` beneath `root`
/// (`target` names it in an error): every `secrets` directory directly in it.
///
/// # Errors
///
/// As [`scan_project_secrets`], less the resolution.
pub(super) fn scan_dir_secrets(
    root: &RootFd,
    dir_rel: &RelPath,
    target: &str,
) -> Result<SecretScan, HelperError> {
    let mut walk = Walk::new(root, target);
    for secrets in read_dir_names(root, dir_rel, target, "project", NonUtf8::Skip)? {
        if !secrets.eq_ignore_ascii_case(SECRETS_DIR) {
            continue;
        }
        let secrets_rel = dir_rel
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
        walk.dir(&secrets_rel, "", 0)?;
    }
    Ok(walk.scan)
}

/// One entry at or beneath a `secrets` directory, `rel` beneath `root`
/// (`target` names it in an error): a file another project delivers (an
/// `env_file`, a `secrets:` or `configs:` `file:`, a bind), or a directory
/// whose whole tree is bound. Read as an entry directly in `secrets/` is
/// ([`SecretScan`]): a file that cannot be read leaves `values_error` set.
/// `is_env` reads the file as an env file whatever its name (it is delivered
/// as one).
///
/// # Errors
///
/// The entry cannot be opened, or is a symlink.
pub(super) fn scan_secret_entry(
    root: &RootFd,
    rel: &RelPath,
    target: &str,
    is_env: bool,
) -> Result<SecretScan, HelperError> {
    let mut walk = Walk::new(root, target);
    let (_, st) = open_path(root, rel).map_err(|e| helper_error(e, target))?;
    match kind_of(st.st_mode) {
        Kind::Dir => walk.dir(rel, "", 0)?,
        Kind::Symlink => return Err(helper_error(FsOpError::Symlink, target)),
        _ => {
            let shown = rel.components().last().unwrap_or_default().to_string();
            let is_env = is_env || shown.to_ascii_lowercase().ends_with(".env");
            walk.file(rel, target, &shown, is_env, false);
        }
    }
    Ok(walk.scan)
}

struct Walk<'a> {
    root: &'a RootFd,
    target: &'a str,
    scan: SecretScan,
    /// Files read and subdirectories entered so far, against
    /// [`SECRET_SCAN_MAX`]: a tree of many empty directories is bounded too.
    files: usize,
    /// The file cap's warning has been emitted (once per walk).
    cap_warned: bool,
    /// Bytes of scrub candidates collected so far, against
    /// [`SCRUB_VALUES_MAX`].
    value_bytes: usize,
    /// The candidate cap was hit: no further file contributes candidates (the
    /// names are still collected), and `values_error` says why.
    values_full: bool,
    /// Skip warnings emitted so far, against [`SECRET_WARN_MAX`].
    warnings: usize,
}

/// The most skip warnings one walk logs; the rest are counted in one line.
const SECRET_WARN_MAX: usize = 16;

impl<'a> Walk<'a> {
    fn new(root: &'a RootFd, target: &'a str) -> Self {
        Self {
            root,
            target,
            scan: SecretScan::empty(),
            files: 0,
            cap_warned: false,
            value_bytes: 0,
            values_full: false,
            warnings: 0,
        }
    }

    /// Walk the directory `dir_rel` (`prefix` is its path under `secrets/`,
    /// empty or ending `/`; `depth` 0 is `secrets/` itself). The files of a
    /// directory are read before its subdirectories.
    fn dir(&mut self, dir_rel: &RelPath, prefix: &str, depth: usize) -> Result<(), HelperError> {
        let nested = depth > 0;
        let names = match read_dir_names(self.root, dir_rel, self.target, "secrets", NonUtf8::Fail)
        {
            Ok(names) => names,
            Err(e) if nested => {
                // The directory might hold a `*.env` file: names unknown.
                self.skipped(prefix.trim_end_matches('/'), true, &e);
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let mut dirs = Vec::new();
        for name in names {
            let shown = format!("{prefix}{name}");
            let is_env = name.to_ascii_lowercase().ends_with(".env");
            let file_rel = dir_rel
                .join(&name)
                .map_err(|e| HelperError::internal(e.to_string()))?;
            let file_target = self
                .root
                .abs(&file_rel)
                .map_err(|e| helper_error(e, self.target))?
                .to_string();
            let kind = match open_path(self.root, &file_rel) {
                Ok((_, st)) => kind_of(st.st_mode),
                Err(e) => {
                    self.entry_failed(nested, &shown, is_env, helper_error(e, &file_target));
                    continue;
                }
            };
            match kind {
                Kind::Dir => dirs.push((file_rel, shown)),
                Kind::Symlink => self.entry_failed(
                    nested,
                    &shown,
                    is_env,
                    helper_error(FsOpError::Symlink, &file_target),
                ),
                _ => self.file(&file_rel, &file_target, &shown, is_env, nested),
            }
        }
        for (sub_rel, shown) in dirs {
            if depth >= SECRET_WALK_DEPTH {
                let e = HelperError::limit_exceeded(
                    "secrets directory depth",
                    SECRET_WALK_DEPTH as u64,
                    SECRET_WALK_DEPTH as u64 + 1,
                );
                self.skipped(&shown, true, &e);
                continue;
            }
            if self.files >= SECRET_SCAN_MAX {
                let e = HelperError::limit_exceeded(
                    "secrets files and directories",
                    SECRET_SCAN_MAX as u64,
                    SECRET_SCAN_MAX as u64 + 1,
                );
                self.skipped(&shown, true, &e);
                continue;
            }
            self.files += 1;
            self.dir(&sub_rel, &format!("{shown}/"), depth + 1)?;
        }
        Ok(())
    }

    /// Read one non-directory, non-symlink entry.
    fn file(&mut self, rel: &RelPath, file_target: &str, shown: &str, is_env: bool, nested: bool) {
        if self.files >= SECRET_SCAN_MAX {
            // Reading stops: the names of what is left are unknown, and what
            // was read is still scrubbed.
            let e = HelperError::limit_exceeded(
                "secrets files",
                SECRET_SCAN_MAX as u64,
                SECRET_SCAN_MAX as u64 + 1,
            )
            .with("target", self.target);
            if nested {
                if !self.cap_warned {
                    self.cap_warned = true;
                    eprintln!(
                        "hlctrl-priv: warning: {}: secrets file cap {SECRET_SCAN_MAX} reached; \
                         the remaining files are not read and the names are unknown",
                        self.target
                    );
                }
                self.scan.names = None;
            } else {
                self.entry_failed(nested, shown, true, e);
            }
            return;
        }
        self.files += 1;
        let bytes = match locate(self.root, rel)
            .map_err(|e| helper_error(e, file_target))
            .and_then(|located| read_secret_file(&located, file_target))
        {
            Ok(bytes) => bytes,
            Err(e) => {
                self.entry_failed(nested, shown, is_env, e);
                return;
            }
        };
        self.add_candidates(&bytes, is_env);
        // A file that is not UTF-8 or not dotenv yields no names: none are
        // guessed from it. That is only safe for a file that is not an env
        // file (a certificate, a raw password file); a `*.env` file whose
        // keys are unknown leaves the whole set unknown. A key's surrounding
        // whitespace is dropped by the parser: value-level noise, not stream
        // content.
        match String::from_utf8(bytes)
            .ok()
            .and_then(|text| env_keys(&text).ok())
        {
            Some(keys) => {
                if let Some(names) = &mut self.scan.names {
                    names.extend(keys);
                }
            }
            None if is_env => self.scan.names = None,
            None => {}
        }
    }

    /// Collect `bytes`' scrub candidates unless that would take the total past
    /// [`SCRUB_VALUES_MAX`]. Past it the file contributes nothing (it is not
    /// kept partly), later files are not collected either, and `values_error`
    /// is set: the values are incomplete, so a caller that needs them all
    /// (`docker.exec`, `compose.oneshot`) refuses to run unscrubbed.
    fn add_candidates(&mut self, bytes: &[u8], is_env: bool) {
        if self.values_full {
            return;
        }
        let before = self.scan.values.len();
        secret_candidates(bytes, is_env, &mut self.scan.values);
        let added: usize = self.scan.values[before..]
            .iter()
            .filter(|v| v.len() >= SCRUB_MIN_LEN)
            .map(Vec::len)
            .sum();
        self.value_bytes = self.value_bytes.saturating_add(added);
        if self.value_bytes > SCRUB_VALUES_MAX {
            self.scan.values.truncate(before);
            self.values_full = true;
            self.scan.values_error.get_or_insert_with(|| {
                HelperError::limit_exceeded(
                    "secret scrub value bytes",
                    SCRUB_VALUES_MAX as u64,
                    self.value_bytes as u64,
                )
                .with("target", self.target)
            });
        }
    }

    /// An entry that could not be read. Directly in `secrets/` it makes the
    /// values incomplete (strict, as every entry there always has); nested it
    /// is skipped with a warning. Either way a `*.env` entry makes the names
    /// unknown.
    fn entry_failed(&mut self, nested: bool, shown: &str, is_env: bool, e: HelperError) {
        if nested {
            self.skipped(shown, is_env, &e);
        } else {
            if is_env {
                self.scan.names = None;
            }
            self.scan.values_error.get_or_insert(e);
        }
    }

    /// Skip a nested entry: warn, and forget the names when `unknown_names`.
    fn skipped(&mut self, shown: &str, unknown_names: bool, e: &HelperError) {
        self.warnings += 1;
        if self.warnings <= SECRET_WARN_MAX {
            eprintln!("hlctrl-priv: warning: skipping secrets/{shown} ({e})");
        } else if self.warnings == SECRET_WARN_MAX + 1 {
            eprintln!(
                "hlctrl-priv: warning: {}: further skipped secrets entries are not logged",
                self.target
            );
        }
        if unknown_names {
            self.scan.names = None;
        }
    }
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

/// [`SecretScan::values`]' candidates for one file's `bytes`.
///
/// The file's whole content is a candidate with its surrounding whitespace
/// removed: a trailing newline is the file's, not part of the value it holds.
/// Its lines are split by the project's one line rule
/// ([`crate::line::strip_line_ending_bytes`]), each kept as the splitter
/// returns it and, where it differs, also without surrounding whitespace.
/// For an env file (`is_env`) the unquoted text after each line's first `=` is
/// a candidate too, and for any file that parses as dotenv each value as
/// compose would interpolate it. A comment (`#`) and a PEM armor line (`-----BEGIN …-----`)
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
        // A one-line file's line is its whole content: counted once.
        if exact != whole {
            out.push(exact.to_vec());
        }
        if line != exact && line != whole {
            out.push(line.to_vec());
        }
        // Only an env file's line is `KEY=value`; elsewhere `=` is content
        // (a file that parses as dotenv gives its values below).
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
    // Whatever its name, a file that parses as dotenv can be an `env_file`
    // or an interpolation source: each value as compose reads it (quotes,
    // escapes and a trailing comment resolved).
    if let Ok(text) = std::str::from_utf8(bytes) {
        out.extend(
            crate::env::assignment_values(text)
                .into_iter()
                .map(String::into_bytes),
        );
    }
}
/// How [`read_dir_names`] treats an entry whose name is not UTF-8.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum NonUtf8 {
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
pub(super) fn read_dir_names(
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
    let (c, path) = secret_path(
        rt,
        &p.project,
        &p.name,
        Operation::Read,
        &Caller::of(&p.role),
    )?;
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
    let (c, path) = secret_path(
        rt,
        &p.project,
        &p.name,
        Operation::Mutate,
        &Caller::of(&p.role),
    )?;
    let target = c.target();
    let value = ctx.read_input(&p.value)?;
    let value = String::from_utf8(value).map_err(|_| helper_error(FsOpError::NotUtf8, &target))?;
    check_env_value(&p.key, &value).map_err(|e| helper_error(FsOpError::Env(e), &target))?;
    let _scope = rt.locker.scope(ctx, &c.mutation_keys())?;
    ensure_secrets_dir(rt, &c)?;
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

// ---------------------------------------------------------------------------
// secret.generate, secret.copy
// ---------------------------------------------------------------------------

/// Refuse a slot whose `name` and `key` do not pair: a key needs an env file
/// name, and an env file name needs a key (an env secret is written one key
/// at a time, never whole).
pub(super) fn check_slot(
    name: &SecretName,
    key: Option<&EnvKey>,
    field: &str,
) -> Result<(), HelperError> {
    match (key, name.is_env_file()) {
        (Some(_), false) => Err(schema(field, "a key needs an env file name, ending `.env`")),
        (None, true) => Err(schema(
            field,
            "an env file (name ending `.env`) is written one key at a time: a key is required",
        )),
        _ => Ok(()),
    }
}

/// `conflict`, reason `exists`: the destination already has a value and the
/// call did not ask to replace it.
fn exists(target: &str, what: String) -> HelperError {
    conflict(
        "exists",
        format!("{what} already has a value; pass replace to overwrite it"),
    )
    .with("target", target)
}

/// Write `value` into the secret `c` (`key`: one key of that env
/// file, written in `form`) under the lock the caller holds: a whole secret is created `0400`,
/// a new env file `0600`, both with the `secrets` directory's ids. An existing
/// value is overwritten only with `replace`. No hash of either value is
/// computed for the caller, and none leaves.
pub(super) fn put_value(
    rt: &Runtime,
    c: &Checked<'_>,
    key: Option<&EnvKey>,
    form: EnvForm,
    value: &[u8],
    replace: bool,
) -> Result<SecretPutResult, HelperError> {
    let target = c.target();
    ensure_secrets_dir(rt, c)?;
    let located = locate(c.root, &c.rel).map_err(|e| helper_error(e, &target))?;
    let existing = located.stat().map_err(|e| helper_error(e, &target))?;
    let Some(key) = key else {
        if existing.is_none() {
            let w = write_cas(
                rt,
                &located,
                &target,
                &Expect::Absent,
                &Requested::default(),
                Some(SECRET_FILE_MODE),
                value,
                Disclose::Never,
            )?;
            return Ok(SecretPutResult {
                created: true,
                replaced: false,
                before: None,
                after: Some(w.after),
            });
        }
        if !replace {
            return Err(exists(&target, format!("the secret {target}")));
        }
        let fd = located
            .open(PATH_NOFOLLOW, "the secret file")
            .map_err(|e| helper_error(e, &target))?;
        let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, &target))?;
        let verified =
            Verified::regular(fd, st, "the secret file").map_err(|e| helper_error(e, &target))?;
        verified
            .refuse_setid()
            .map_err(|e| helper_error(e, &target))?;
        let after = verified
            .write(value)
            .map_err(|e| helper_error(e, &target))?;
        return Ok(SecretPutResult {
            created: false,
            replaced: true,
            before: Some(rt.stat(&verified.st)),
            after: Some(rt.stat(&after)),
        });
    };
    let value =
        std::str::from_utf8(value).map_err(|_| helper_error(FsOpError::NotUtf8, &target))?;
    let env = |e| helper_error(FsOpError::Env(e), &target);
    form.check(key, value).map_err(env)?;
    if existing.is_none() {
        let (content, _) = form.set("", key, value).map_err(env)?;
        let w = write_cas(
            rt,
            &located,
            &target,
            &Expect::Absent,
            &Requested::default(),
            Some(ENV_FILE_MODE),
            content.as_bytes(),
            Disclose::Never,
        )?;
        return Ok(SecretPutResult {
            created: true,
            replaced: false,
            before: None,
            after: Some(w.after),
        });
    }
    let (verified, text) = read_env(&located, &target)?;
    verified
        .refuse_setid()
        .map_err(|e| helper_error(e, &target))?;
    let (content, replaced) = form.set(&text, key, value).map_err(env)?;
    if replaced && !replace {
        return Err(exists(&target, format!("{key} in {target}")));
    }
    let after = verified
        .write(content.as_bytes())
        .map_err(|e| helper_error(e, &target))?;
    Ok(SecretPutResult {
        created: false,
        replaced,
        before: Some(rt.stat(&verified.st)),
        after: Some(rt.stat(&after)),
    })
}

/// `bytes` random bytes from the kernel, written in `alphabet`.
pub(super) fn random_value(
    bytes: SecretBytes,
    alphabet: SecretAlphabet,
) -> Result<String, HelperError> {
    use base64::Engine as _;
    let mut raw = vec![0u8; bytes.get() as usize];
    getrandom::fill(&mut raw).map_err(|e| HelperError::internal(format!("getrandom: {e}")))?;
    Ok(match alphabet {
        SecretAlphabet::Hex => raw.iter().map(|b| format!("{b:02x}")).collect(),
        SecretAlphabet::Base64url => base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw),
    })
}

fn generate(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: SecretGenerateParams,
) -> Result<SecretPutResult, HelperError> {
    check_slot(&p.name, p.key.as_ref(), "key")?;
    let (c, _) = secret_path(
        rt,
        &p.project,
        &p.name,
        Operation::Mutate,
        &Caller::of(&p.role),
    )?;
    let value = random_value(p.bytes, p.alphabet)?;
    let _scope = rt.locker.scope(ctx, &c.mutation_keys())?;
    put_value(
        rt,
        &c,
        p.key.as_ref(),
        EnvForm::Dotenv,
        value.as_bytes(),
        p.replace,
    )
}

/// Refuse a copy between a whole file and an env key.
pub(super) fn check_copy(
    from: &SecretName,
    from_key: Option<&EnvKey>,
    to: &SecretName,
    to_key: Option<&EnvKey>,
) -> Result<(), HelperError> {
    check_slot(from, from_key, "from")?;
    check_slot(to, to_key, "to")?;
    if from_key.is_some() != to_key.is_some() {
        return Err(schema(
            "to",
            "from and to must have the same shape: both whole secret files, or both env-file keys",
        ));
    }
    Ok(())
}

fn copy(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: SecretCopyParams,
) -> Result<SecretPutResult, HelperError> {
    let SecretCopyParams {
        from,
        to,
        replace,
        role,
    } = p;
    let caller = Caller::of(&role);
    check_copy(&from.name, from.key.as_ref(), &to.name, to.key.as_ref())?;
    if from == to {
        return Err(schema("to", "from and to name the same secret"));
    }
    // The source is read here and its value never leaves this op, so the
    // floor's read rule (content never leaves the helper) holds.
    let (src, _) = secret_path(rt, &from.project, &from.name, Operation::Read, &caller)?;
    let (dst, _) = secret_path(rt, &to.project, &to.name, Operation::Mutate, &caller)?;
    // Both projects EX, taken as one set in the locker's order: the source
    // cannot change between the read and the write.
    let mut keys = KeySet::new();
    keys.extend(&src.mutation_keys());
    keys.extend(&dst.mutation_keys());
    let _scope = rt.locker.scope(ctx, &keys)?;
    let value = read_slot(&src, from.key.as_ref(), EnvForm::Dotenv)?;
    put_value(rt, &dst, to.key.as_ref(), EnvForm::Dotenv, &value, replace)
}

/// The value the source secret holds: the whole file's bytes, or one env key's
/// value ([`env_value`]). `not_found` when the file or the key is absent.
pub(super) fn read_slot(
    c: &Checked<'_>,
    key: Option<&EnvKey>,
    form: EnvForm,
) -> Result<Vec<u8>, HelperError> {
    let target = c.target();
    let located = locate(c.root, &c.rel).map_err(|e| helper_error(e, &target))?;
    let Some(key) = key else {
        return read_secret_file(&located, &target);
    };
    let (_, text) = read_env(&located, &target)?;
    match form
        .get(&text, key)
        .map_err(|e| helper_error(FsOpError::Env(e), &target))?
    {
        Some(v) => Ok(v.as_bytes().to_vec()),
        None => Err(
            HelperError::new(ErrorKind::NotFound, format!("{target} does not set {key}"))
                .with("target", target.as_str()),
        ),
    }
}

// ---------------------------------------------------------------------------
// secret.list, secret.delete
// ---------------------------------------------------------------------------

/// `secret.list`: every entry directly in `<project dir>/secrets`, with its
/// stat, its kind and the lengths of what it holds. Each regular file is read
/// (bounded by the whole-file cap) to tell an env file's keys and a private
/// key apart; no byte of content, digest or fingerprint is returned. A
/// project without a `secrets` directory lists empty. An entry whose name is
/// not UTF-8 cannot be named in the result and is left out.
fn list(rt: &Runtime, p: SecretListParams) -> Result<SecretListResult, HelperError> {
    let caller = Caller::of(&p.role);
    let dir = rt.projects.resolve(&rt.roots, &p.project)?;
    let rel = dir
        .rel
        .join(SECRETS_DIR)
        .map_err(|e| HelperError::internal(e.to_string()))?;
    let path = PathRef {
        root: dir.root,
        rel,
    };
    // Enumerating names is not reading values: the floor's read rule does not
    // apply, as for `secret.env_keys`.
    list_dir(rt, &check(rt, &path, Operation::Read, &caller)?)
}

/// [`list`] of the `secrets` directory `c`.
pub(super) fn list_dir(rt: &Runtime, c: &Checked<'_>) -> Result<SecretListResult, HelperError> {
    let target = c.target();
    let names = match read_dir_names(c.root, &c.rel, &target, "secrets", NonUtf8::Skip) {
        Ok(names) => names,
        Err(e) if e.kind == ErrorKind::NotFound => {
            return Ok(SecretListResult {
                entries: Vec::new(),
            });
        }
        Err(e) => return Err(e),
    };
    let mut entries = Vec::with_capacity(names.len());
    for name in names {
        let rel = c
            .rel
            .join(&name)
            .map_err(|e| HelperError::internal(e.to_string()))?;
        let file_target = c
            .root
            .abs(&rel)
            .map_err(|e| helper_error(e, &target))?
            .to_string();
        let (fd, st) = open_path(c.root, &rel).map_err(|e| helper_error(e, &file_target))?;
        entries.push(secret_info(rt, name, fd, st, &file_target));
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(SecretListResult { entries })
}

/// One `secret.list` entry from its `O_PATH` fd and stat.
fn secret_info(
    rt: &Runtime,
    name: String,
    fd: std::os::fd::OwnedFd,
    st: rustix::fs::Stat,
    file_target: &str,
) -> SecretInfo {
    let stat = rt.stat(&st);
    let is_env = crate::env::is_env_file_name(&name);
    let mut info = SecretInfo {
        name,
        kind: SecretKind::Other,
        size: stat.size,
        mtime_ns: stat.mtime_ns,
        uid: stat.uid,
        gid: stat.gid,
        owner: stat.owner,
        group: stat.group,
        mode: stat.mode,
        value_len: None,
        keys: None,
        keys_error: None,
    };
    if kind_of(st.st_mode) != Kind::File {
        return info;
    }
    let read = Verified::regular(fd, st, "the secret file")
        .and_then(|v| v.read_all("the secret file"))
        .map_err(|e| helper_error(e, file_target));
    let bytes = match read {
        Ok((bytes, _)) => bytes,
        Err(e) => {
            if is_env {
                info.kind = SecretKind::Env;
                info.keys_error = Some(e.message);
            }
            return info;
        }
    };
    if is_env {
        info.kind = SecretKind::Env;
        match std::str::from_utf8(&bytes) {
            Ok(text) => match env_value_lens(text) {
                Ok(lens) => {
                    info.keys = Some(
                        lens.into_iter()
                            .map(|l| SecretKeyLen {
                                key: l.key,
                                value_len: l.value_len,
                            })
                            .collect(),
                    );
                }
                Err(e) => info.keys_error = Some(e.to_string()),
            },
            Err(_) => info.keys_error = Some("the file is not UTF-8".to_string()),
        }
        return info;
    }
    info.kind = if holds_private_key(&bytes) || is_key_file_name(&info.name) {
        SecretKind::PrivateKey
    } else {
        SecretKind::File
    };
    info.value_len = Some(crate::line::strip_line_ending_bytes(&bytes).len() as u64);
    info
}

/// `secret.delete`: under the project lock, unlink the whole secret file, or
/// with `key` rewrite the env file in place without that key's line. The
/// file must be a regular file with one link: a symlink, a directory and a
/// hardlinked file are refused, so the unlink cannot reach another name's
/// content. The pre-write snapshot is the caller's, taken in the same lock
/// session before this op.
fn delete(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: SecretDeleteParams,
) -> Result<Mutated, HelperError> {
    if p.key.is_some() {
        require_env_name(&p.name)?;
    }
    let (c, _) = secret_path(
        rt,
        &p.project,
        &p.name,
        Operation::Mutate,
        &Caller::of(&p.role),
    )?;
    delete_at(
        rt,
        ctx,
        &c,
        p.key.as_ref(),
        EnvForm::Dotenv,
        &c.mutation_keys(),
    )
}

/// [`delete`] of the secret `c`, holding `keys`.
pub(super) fn delete_at(
    rt: &Runtime,
    ctx: &CallContext<'_>,
    c: &Checked<'_>,
    key: Option<&EnvKey>,
    form: EnvForm,
    keys: &KeySet,
) -> Result<Mutated, HelperError> {
    let target = c.target();
    let located = locate(c.root, &c.rel).map_err(|e| helper_error(e, &target))?;
    let fd = located
        .open(PATH_NOFOLLOW, "the secret file")
        .map_err(|e| helper_error(e, &target))?;
    let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, &target))?;
    let verified =
        Verified::regular(fd, st, "the secret file").map_err(|e| helper_error(e, &target))?;
    let _scope = rt.locker.scope(ctx, keys)?;
    // Under the lock: the name must still be the verified inode.
    let now = located
        .stat()
        .map_err(|e| helper_error(e, &target))?
        .ok_or_else(|| helper_error(FsOpError::NotFound { what: "the secret" }, &target))?;
    if !same_inode(&now, &verified.st) {
        return Err(helper_error(FsOpError::Changed, &target));
    }
    let before = Some(rt.stat(&verified.st));
    let Some(key) = key else {
        unlink(&located.parent, &located.name).map_err(|e| helper_error(e, &target))?;
        return Ok(Mutated {
            before,
            after: None,
        });
    };
    verified
        .refuse_setid()
        .map_err(|e| helper_error(e, &target))?;
    let (bytes, _) = verified
        .read_all("the env file")
        .map_err(|e| helper_error(e, &target))?;
    let text = String::from_utf8(bytes).map_err(|_| helper_error(FsOpError::NotUtf8, &target))?;
    let content = form
        .remove(&text, key)
        .map_err(|e| helper_error(FsOpError::Env(e), &target))?
        .ok_or_else(|| {
            HelperError::new(ErrorKind::NotFound, format!("{target} does not set {key}"))
                .with("target", target.as_str())
        })?;
    let after = verified
        .write(content.as_bytes())
        .map_err(|e| helper_error(e, &target))?;
    Ok(Mutated {
        before,
        after: Some(rt.stat(&after)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_values_have_the_alphabet_and_length_asked_for() {
        for n in [SecretBytes::MIN, 32, SecretBytes::MAX] {
            let bytes = SecretBytes::parse(n).unwrap();
            let hex = random_value(bytes, SecretAlphabet::Hex).unwrap();
            assert_eq!(hex.len(), 2 * n as usize);
            assert!(
                hex.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            );
            let b64 = random_value(bytes, SecretAlphabet::Base64url).unwrap();
            assert_eq!(b64.len(), (4 * n as usize).div_ceil(3));
            assert!(
                b64.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            );
        }
        let a = random_value(SecretBytes::default(), SecretAlphabet::Hex).unwrap();
        let b = random_value(SecretBytes::default(), SecretAlphabet::Hex).unwrap();
        assert_ne!(a, b);
    }

    /// Every generated value is one an env file can hold, and the
    /// `docker.exec` scrub's candidates for the file it is written to
    /// include it, as a whole file and as an env key.
    #[test]
    fn generated_values_are_env_safe_and_scrubbed() {
        let key = EnvKey::parse("API_KEY").unwrap();
        for alphabet in [SecretAlphabet::Hex, SecretAlphabet::Base64url] {
            let v = random_value(SecretBytes::default(), alphabet).unwrap();
            check_env_value(&key, &v).unwrap();
            let env = splice_env_value("A='x'\n", &EnvSlot::Append, &key, &v);
            let mut out = Vec::new();
            secret_candidates(env.as_bytes(), true, &mut out);
            assert!(out.iter().any(|c| c == v.as_bytes()), "env key {v}");
            let mut out = Vec::new();
            secret_candidates(v.as_bytes(), false, &mut out);
            assert!(out.iter().any(|c| c == v.as_bytes()), "whole file {v}");
        }
    }

    #[test]
    fn a_slot_pairs_env_names_with_keys() {
        let key = EnvKey::parse("K").unwrap();
        let name = |s: &str| SecretName::parse(s).unwrap();
        check_slot(&name("a.env"), Some(&key), "to").unwrap();
        check_slot(&name("pw"), None, "to").unwrap();
        for (n, k) in [("pw", Some(&key)), ("a.env", None)] {
            let e = check_slot(&name(n), k, "to").unwrap_err();
            assert_eq!(e.kind, ErrorKind::Schema, "{n}");
        }
    }
}
