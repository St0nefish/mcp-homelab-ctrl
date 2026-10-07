//! `secret.set`, `secret.env_keys`, `secret.env_set` (§8.1, §11.5).
//!
//! The target is always `<project dir>/secrets/<name>`. No value is ever
//! returned or logged: results carry stats and key names only, and the one
//! hash that leaves is `stale_read.actual` on `secret.set` (§8.1).

use std::os::fd::AsFd;
use std::sync::Arc;

use super::file::{Disclose, Written, write_cas};
use super::{Checked, Runtime, check, helper_error, schema};
use crate::env::{EnvSlot, check_env_value, env_keys, locate_env_key, splice_env_value};
use crate::floor::SECRETS_DIR;
use crate::fsops::FsOpError;
use crate::fsops::attrs::{Requested, new_object_attrs, validate_mode};
use crate::fsops::create::create_dir;
use crate::fsops::edit::Verified;
use crate::fsops::resolve::{Located, PATH_NOFOLLOW, fstat, locate};
use crate::fsops::stat::kind_of;
use crate::guard::Operation;
use crate::proto::error::HelperError;
use crate::proto::fs_ops::{
    SecretEnvKeys, SecretEnvKeysParams, SecretEnvKeysResult, SecretEnvSet, SecretEnvSetParams,
    SecretEnvSetResult, SecretSet, SecretSetParams, SecretSetResult,
};
use crate::proto::types::{Expect, Kind, PathRef, ProjectName, SecretName};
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
