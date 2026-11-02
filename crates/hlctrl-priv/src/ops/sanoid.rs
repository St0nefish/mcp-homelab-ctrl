//! The `sanoid.*` op handlers (§11.12): read and edit the node's
//! `sanoid.conf`, one dataset's section at a time.
//!
//! Every handler first needs the policy's `sanoid` section: without it the
//! op is `denied` (`sanoid_not_configured`), and on NixOS, where the file is
//! generated from the system configuration, `unavailable`. The file is the
//! policy's `sanoid.config`; its directory is opened from `/` without a
//! symlink in any component and must be owned by the helper's uid and not
//! writable by group or others.
//!
//! # Locks (§9.3)
//!
//! | op | keys |
//! |---|---|
//! | `get` | none |
//! | `set`, `remove` | EX on the project key [`LOCK_NAME`] |
//!
//! [`LOCK_NAME`] is not a project: a project name starts with `[a-z0-9]`, so
//! a leading `.` cannot collide with a compose project. It serialises the
//! read-compare-validate-replace of the file between helper processes.
//!
//! # Write path
//!
//! Under the lock the file is read again and its sha256 compared with the
//! request's `expected_sha256` (`stale_read` on a difference). The edited
//! text is written into a private scratch directory with a copy of
//! `sanoid.defaults.conf` and checked by `sanoid` ([`crate::sanoid::check`]);
//! a rejection leaves the file alone. Only then is it written to a temp file
//! in the file's own directory (`O_CREAT|O_EXCL`), given the original's
//! owner, group and mode, synced, and renamed over the original, after one
//! last comparison of the original's sha256. ACLs and extended attributes
//! are not copied. No backup is written.

use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::{AtFlags, Gid, Mode, OFlags, Stat as RawStat, Uid};
use rustix::io::Errno;

use super::zfs::{conflict, dataset_check, not_found};
use super::{Runtime, denied, helper_error};
use crate::exec::CaptureLimits;
use crate::fsops::FsOpError;
use crate::fsops::edit::{MAX_FILE_BYTES, Verified, read_bounded};
use crate::fsops::resolve::{PATH_NOFOLLOW, fstat, open_beneath, open_dir_nosymlink};
use crate::guard::Operation;
use crate::lock::{KeySet, LockTarget};
use crate::policy::{SANOID_CONF_NAME, Sanoid};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::ops::{LockMode, Platform};
use crate::proto::sanoid_ops::{
    SanoidChangeResult, SanoidGet, SanoidGetParams, SanoidGetResult, SanoidRemove,
    SanoidRemoveParams, SanoidSet, SanoidSetParams,
};
use crate::proto::stream::Sha256Hex;
use crate::proto::types::LockName;
use crate::proto::zfs_ops::Dataset;
use crate::sanoid::check::{self, DEFAULTS, Scratch};
use crate::sanoid::conf::{Conf, EditError, Spec};
use crate::server::{CallContext, Dispatcher};

/// The project lock key every `sanoid.set` and `sanoid.remove` takes.
pub const LOCK_NAME: &str = ".sanoid";

/// What the handlers share.
pub struct SanoidEnv {
    pub rt: Arc<Runtime>,
    pub limits: CaptureLimits,
}

impl SanoidEnv {
    pub fn system(rt: Arc<Runtime>) -> Self {
        Self {
            rt,
            limits: CaptureLimits::default(),
        }
    }
}

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    register_with(d, &Arc::new(SanoidEnv::system(rt.clone())));
}

pub fn register_with(d: &mut Dispatcher, env: &Arc<SanoidEnv>) {
    let e = env.clone();
    d.register::<SanoidGet, _>(move |_ctx, p| get(&e, p));
    let e = env.clone();
    d.register::<SanoidSet, _>(move |ctx, p| set(&e, ctx, p));
    let e = env.clone();
    d.register::<SanoidRemove, _>(move |ctx, p| remove(&e, ctx, p));
}

// ---------------------------------------------------------------------------
// The file
// ---------------------------------------------------------------------------

fn section(rt: &Runtime) -> Result<&Sanoid, HelperError> {
    let s = rt.policy.sanoid().ok_or_else(|| {
        denied(
            "sanoid_not_configured",
            "sanoid",
            "this node's policy has no `sanoid` section, so the sanoid ops are off",
        )
    })?;
    if rt.programs.platform() == Platform::Nixos {
        return Err(HelperError::new(
            ErrorKind::Unavailable,
            "NixOS generates sanoid.conf from the system configuration; it cannot be edited here",
        )
        .with("feature", "sanoid")
        .with("reason", "nixos"));
    }
    Ok(s)
}

/// The directory of `sanoid.conf`, opened and checked.
fn open_dir(s: &Sanoid) -> Result<OwnedFd, HelperError> {
    let target = s.dir().to_string();
    let dir = open_dir_nosymlink(s.dir()).map_err(|e| helper_error(e, &target))?;
    let st = fstat(dir.as_fd()).map_err(|e| helper_error(e, &target))?;
    if st.st_uid != rustix::process::geteuid().as_raw() || st.st_mode & 0o022 != 0 {
        return Err(denied(
            "sanoid_dir_untrusted",
            &target,
            format!(
                "{target} must be owned by the helper's user and not writable by group or others"
            ),
        ));
    }
    Ok(dir)
}

struct Loaded {
    text: String,
    sha: Sha256Hex,
    st: RawStat,
}

fn load(dir: &OwnedFd, s: &Sanoid) -> Result<Loaded, HelperError> {
    let target = format!("{}/{SANOID_CONF_NAME}", s.dir());
    let fd = open_beneath(dir.as_fd(), SANOID_CONF_NAME, PATH_NOFOLLOW, "sanoid.conf")
        .map_err(|e| helper_error(e, &target))?;
    let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, &target))?;
    let v = Verified::regular(fd, st, "sanoid.conf").map_err(|e| helper_error(e, &target))?;
    v.refuse_setid().map_err(|e| helper_error(e, &target))?;
    let (bytes, sha) = v
        .read_all("sanoid.conf")
        .map_err(|e| helper_error(e, &target))?;
    let text = String::from_utf8(bytes).map_err(|_| {
        HelperError::invalid_input("sanoid.conf is not valid UTF-8").with("target", target)
    })?;
    Ok(Loaded {
        text,
        sha,
        st: v.st,
    })
}

/// `sanoid.defaults.conf` next to the file: read through a symlink if it is
/// one (packages link it into place), but only a regular file owned by the
/// helper's user and not writable by group or others.
fn defaults(dir: &OwnedFd, s: &Sanoid) -> Result<Vec<u8>, HelperError> {
    let target = format!("{}/{DEFAULTS}", s.dir());
    let fd = rustix::fs::openat(
        dir,
        DEFAULTS,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::NOENT => HelperError::new(
            ErrorKind::Unavailable,
            format!("{target} does not exist; sanoid cannot check a candidate without it"),
        )
        .with("feature", "sanoid")
        .with("reason", "no_defaults"),
        other => helper_error(FsOpError::syscall("openat", other), &target),
    })?;
    let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, &target))?;
    let regular = (st.st_mode & 0o170_000) == 0o100_000;
    if !regular || st.st_uid != rustix::process::geteuid().as_raw() || st.st_mode & 0o022 != 0 {
        return Err(denied(
            "sanoid_defaults_untrusted",
            &target,
            format!(
                "{target} is {} owned by uid {} with mode {:04o}; it must be a regular file \
                 owned by the helper's user and not writable by group or others",
                if regular {
                    "a regular file"
                } else {
                    "not a regular file,"
                },
                st.st_uid,
                st.st_mode & 0o7777
            ),
        ));
    }
    read_bounded(fd.as_fd(), "sanoid.defaults.conf", MAX_FILE_BYTES)
        .map_err(|e| helper_error(e, &target))
}

fn edit_error(e: EditError) -> HelperError {
    match &e {
        EditError::NotRepresentable { .. } | EditError::TemplateName { .. } => {
            HelperError::schema("dataset", e.to_string())
        }
        EditError::NoSuchTemplate { .. } => HelperError::schema("use_template", e.to_string()),
        EditError::Empty => HelperError::schema("params", e.to_string()),
        EditError::UnderZfsRecursive { .. } | EditError::ZfsOverDescendants { .. } => {
            conflict("zfs_recursion", e.to_string())
        }
        EditError::Duplicate { .. } | EditError::Unsupported { .. } | EditError::Syntax { .. } => {
            conflict("sanoid_conf", e.to_string())
        }
    }
}

fn stale(expected: &Sha256Hex, actual: &Sha256Hex) -> HelperError {
    helper_error(
        FsOpError::StaleRead {
            expected: expected.to_string(),
            actual: actual.to_string(),
        },
        SANOID_CONF_NAME,
    )
}

// ---------------------------------------------------------------------------
// sanoid.get
// ---------------------------------------------------------------------------

fn get(env: &SanoidEnv, p: SanoidGetParams) -> Result<SanoidGetResult, HelperError> {
    let s = section(&env.rt)?;
    if let Some(d) = &p.dataset {
        dataset_check(&env.rt, d.name(), Operation::Read)?;
    }
    let dir = open_dir(s)?;
    let file = load(&dir, s)?;
    let conf = Conf::parse(&file.text);
    // The defaults are context for the effective values: a file that cannot
    // be used (missing, not trusted, unreadable) degrades to a note that
    // names the refusal, not an error.
    let effective = p.dataset.as_ref().map(|d| {
        let defaults = defaults(&dir, s)
            .map_err(|e| e.message)
            .and_then(|b| String::from_utf8(b).map_err(|_| format!("{DEFAULTS} is not UTF-8")));
        conf.effective(d, defaults.as_deref().map_err(String::as_str))
    });
    Ok(SanoidGetResult {
        sha256: file.sha,
        sections: conf.sections(),
        templates: conf.templates(),
        effective,
    })
}

// ---------------------------------------------------------------------------
// sanoid.set, sanoid.remove
// ---------------------------------------------------------------------------

fn set(
    env: &SanoidEnv,
    ctx: &mut CallContext<'_>,
    p: SanoidSetParams,
) -> Result<SanoidChangeResult, HelperError> {
    let spec = Spec {
        use_template: p.use_template,
        autosnap: p.autosnap,
        autoprune: p.autoprune,
        recursive: p.recursive,
        process_children_only: p.process_children_only,
    };
    change(env, ctx, &p.dataset, &p.expected_sha256, |conf, name| {
        conf.set(name, &spec).map(Some).map_err(edit_error)
    })
}

fn remove(
    env: &SanoidEnv,
    ctx: &mut CallContext<'_>,
    p: SanoidRemoveParams,
) -> Result<SanoidChangeResult, HelperError> {
    change(
        env,
        ctx,
        &p.dataset,
        &p.expected_sha256,
        |conf, name| match conf.remove(name).map_err(edit_error)? {
            Some(text) => Ok(Some(text)),
            None => Err(not_found("sanoid section", name)),
        },
    )
}

/// The shared mutation: lock, compare, edit, validate, replace.
fn change(
    env: &SanoidEnv,
    ctx: &mut CallContext<'_>,
    dataset: &Dataset,
    expected: &Sha256Hex,
    edit: impl FnOnce(&Conf<'_>, &str) -> Result<Option<String>, HelperError>,
) -> Result<SanoidChangeResult, HelperError> {
    let rt = &env.rt;
    let s = section(rt)?;
    dataset_check(rt, dataset.name(), Operation::Mutate)?;
    let name = dataset.to_string();
    let lock = LockName::parse(LOCK_NAME).map_err(|e| HelperError::internal(e.to_string()))?;
    let _scope = rt.locker.scope(
        ctx,
        &KeySet::new().with(LockTarget::project(&lock), LockMode::Ex),
    )?;
    let dir = open_dir(s)?;
    let file = load(&dir, s)?;
    if &file.sha != expected {
        return Err(stale(expected, &file.sha));
    }
    let conf = Conf::parse(&file.text);
    let before = conf.section_text(&name).to_string();
    let kept_keys = conf.unmanaged_keys(&name);
    let new_text = edit(&conf, &name)?.unwrap_or_else(|| file.text.clone());
    if new_text == file.text {
        return Ok(SanoidChangeResult {
            changed: false,
            sha256_before: file.sha.clone(),
            sha256_after: file.sha,
            after: before.clone(),
            before,
            kept_keys,
            warnings: Vec::new(),
        });
    }

    // Validate with sanoid before anything is written.
    let base = rt
        .locker
        .dirs()
        .locks
        .parent()
        .ok_or_else(|| HelperError::internal("the lock directory has no parent"))?
        .to_path_buf();
    check::require_version(&rt.programs, &env.limits)?;
    {
        let scratch = Scratch::create(&base, new_text.as_bytes(), &defaults(&dir, s)?)?;
        check::run(&rt.programs, &scratch, &env.limits)?;
    }

    // One last look: nothing changed the file while sanoid ran.
    let again = load(&dir, s)?;
    if again.sha != file.sha {
        return Err(stale(&file.sha, &again.sha));
    }
    let warnings = replace(&dir, new_text.as_bytes(), &file.st)
        .map_err(|e| helper_error(e, &format!("{}/{SANOID_CONF_NAME}", s.dir())))?;

    let after = Conf::parse(&new_text).section_text(&name).to_string();
    Ok(SanoidChangeResult {
        changed: true,
        sha256_before: file.sha,
        sha256_after: Sha256Hex::of(new_text.as_bytes()),
        before,
        after,
        kept_keys,
        warnings,
    })
}

/// `.sanoid.conf.hlctrl-<16 hex>.tmp`
fn temp_name() -> Result<String, FsOpError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| FsOpError::syscall("getrandom", Errno::IO))?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(".{SANOID_CONF_NAME}.hlctrl-{hex}.tmp"))
}

fn write_all(fd: &OwnedFd, mut content: &[u8]) -> Result<(), FsOpError> {
    while !content.is_empty() {
        match rustix::io::write(fd, content) {
            Ok(0) => return Err(FsOpError::syscall("write", Errno::IO)),
            Ok(n) => content = &content[n..],
            Err(Errno::INTR) => {}
            Err(e) => return Err(FsOpError::syscall("write", e)),
        }
    }
    Ok(())
}

/// Write `content` to a new file beside `sanoid.conf` with `original`'s owner,
/// group and mode, sync it, and rename it over `sanoid.conf`. On any failure
/// up to and including the rename the temp file is removed and `sanoid.conf`
/// is as it was. After the rename the file has changed for good: a failed
/// sync of the directory is returned as a warning, not an error.
fn replace(dir: &OwnedFd, content: &[u8], original: &RawStat) -> Result<Vec<String>, FsOpError> {
    let tmp = temp_name()?;
    let fd = rustix::fs::openat(
        dir,
        tmp.as_str(),
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| FsOpError::syscall("openat(O_CREAT|O_EXCL)", e))?;
    let result = (|| {
        write_all(&fd, content)?;
        rustix::fs::fchown(
            &fd,
            Some(Uid::from_raw(original.st_uid)),
            Some(Gid::from_raw(original.st_gid)),
        )
        .map_err(|e| FsOpError::syscall("fchown", e))?;
        // chmod after chown: chown can clear mode bits.
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(original.st_mode & 0o7777))
            .map_err(|e| FsOpError::syscall("fchmod", e))?;
        rustix::fs::fsync(&fd).map_err(|e| FsOpError::syscall("fsync", e))?;
        rustix::fs::renameat(dir, tmp.as_str(), dir, SANOID_CONF_NAME)
            .map_err(|e| FsOpError::syscall("renameat", e))
    })();
    // After a successful rename the temp name is gone (`ENOENT` is fine).
    let _ = rustix::fs::unlinkat(dir, tmp.as_str(), AtFlags::empty());
    result?;
    Ok(match rustix::fs::fsync(dir) {
        Ok(()) => Vec::new(),
        Err(e) => vec![format!(
            "sanoid.conf was replaced, but syncing its directory failed ({e}); the change may \
             not survive a crash"
        )],
    })
}

#[cfg(test)]
mod tests;
