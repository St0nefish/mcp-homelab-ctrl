//! `file.read`, `file.write`, `file.attrs`, `file.remove`, `file.rename`
//! (§11.4).

use super::caller::Caller;
use super::scrub::Secrets;
use std::os::fd::AsFd;
use std::sync::Arc;

use rustix::fs::{AtFlags, Gid, OFlags, RenameFlags, Uid};
use rustix::io::Errno;

use super::{Checked, Runtime, check_fs, denied, helper_error, schema};
use crate::floor::{FloorRule, holds_private_key};
use crate::fsops::FsOpError;
use crate::fsops::attrs::{Requested, default_mode_for, new_object_attrs, validate_mode};
use crate::fsops::create::create_file;
use crate::fsops::dir::unlink;
use crate::fsops::edit::{FILE_LOCK_WAIT, MAX_FILE_BYTES, Verified, read_bounded};
use crate::fsops::resolve::{Located, PATH_NOFOLLOW, fstat, locate, open_path};
use crate::fsops::stat::{kind_of, same_inode};
use crate::guard::Operation;
use crate::lock::KeySet;
use crate::proto::error::HelperError;
use crate::proto::fs_ops::{
    FileAttrs, FileAttrsParams, FileRead, FileReadParams, FileReadResult, FileRemove,
    FileRemoveParams, FileRename, FileRenameParams, FileWrite, FileWriteParams, FileWriteResult,
};
use crate::proto::stream::{STREAM_OUT, Sha256Hex};
use crate::proto::types::{Expect, Kind, Mutated, RemoveExpect, Stat};
use crate::server::{CallContext, Dispatcher};

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    let r = rt.clone();
    d.register::<FileRead, _>(move |ctx, p| read(&r, ctx, p));
    let r = rt.clone();
    d.register::<FileWrite, _>(move |ctx, p| write(&r, ctx, p));
    let r = rt.clone();
    d.register::<FileAttrs, _>(move |ctx, p| attrs(&r, ctx, p));
    let r = rt.clone();
    d.register::<FileRemove, _>(move |ctx, p| remove(&r, ctx, p));
    let r = rt.clone();
    d.register::<FileRename, _>(move |ctx, p| rename(&r, ctx, p));
}

/// `denied` for a read of write-only content (§8).
fn refuse_read(c: &Checked<'_>, op: &str) -> Result<(), HelperError> {
    if let Some(rule) = c.floor
        && c.write_only()
    {
        return Err(denied(
            rule.id(),
            &c.target(),
            format!("{op} is refused on a {rule} path: its content never leaves the helper"),
        ));
    }
    Ok(())
}

/// `denied` with `secret_content` when `bytes` hold a private key (§8). The
/// rule is judged on the content, whatever the file is called and whichever
/// role asks; `bytes` are bounded by the read that produced them, never more
/// than [`crate::floor::SNIFF_MAX_BYTES`].
fn refuse_key_content(bytes: &[u8], target: &str, why: &str) -> Result<(), HelperError> {
    if holds_private_key(bytes) {
        return Err(denied(
            FloorRule::SecretContent.id(),
            target,
            format!("{target} holds a private key: {why}"),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// file.read
// ---------------------------------------------------------------------------

fn read(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: FileReadParams,
) -> Result<FileReadResult, HelperError> {
    let c = check_fs(rt, &p.path, Operation::Read, &Caller::of(&p.role))?;
    refuse_read(&c, "file.read")?;
    let target = c.target();
    let (fd, st) = open_path(c.root, &c.rel).map_err(|e| helper_error(e, &target))?;
    let kind = kind_of(st.st_mode);
    if kind != Kind::File {
        return Err(helper_error(
            if kind == Kind::Symlink {
                FsOpError::Symlink
            } else {
                FsOpError::WrongKind {
                    what: "the target",
                    expected: "regular file",
                    found: kind,
                }
            },
            &target,
        ));
    }
    // A second name for the inode is refused, as for every other file op:
    // a hard link under a plain name to a floored file (`secrets/db`,
    // `acme.json`) would otherwise read it past the floor its own name holds.
    if st.st_nlink > 1 {
        return Err(helper_error(
            FsOpError::Hardlinked {
                nlink: crate::fsops::stat::nlink(&st),
            },
            &target,
        ));
    }
    let max = u64::from(p.max_bytes.get());
    let size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if size > max {
        return Err(helper_error(
            FsOpError::TooLarge {
                what: "max_bytes",
                size,
                max,
            },
            &target,
        ));
    }
    let io =
        crate::fsops::fixed::reopen(&fd, OFlags::RDONLY).map_err(|e| helper_error(e, &target))?;
    let io_st = fstat(io.as_fd()).map_err(|e| helper_error(e, &target))?;
    if !same_inode(&io_st, &st) {
        return Err(helper_error(FsOpError::Changed, &target));
    }
    // Up to max + 1: a file that grew past the bound is refused, never
    // truncated.
    let bytes = read_bounded(io.as_fd(), "max_bytes", max).map_err(|e| helper_error(e, &target))?;
    // The whole file is in hand (a larger one was refused above), so the
    // sniff sees every byte that would leave. A file an `fs.redact` rule
    // covers is exempt: the controller masks it before anything is shown
    // (an inline key in a service config is what redaction exists for).
    if !rt.policy.redacts(&c.abs) {
        refuse_key_content(
            &bytes,
            &target,
            "file.read is refused, its content never leaves the helper",
        )?;
    }
    // No value of the secret set's file-read view leaves (§8.2, F14). Built
    // before a byte is sent: a set that cannot be established refuses the
    // read.
    let secrets = Secrets::path(rt, &Caller::of(&p.role), &c)?;
    let set = secrets.file_read_set()?;
    let sent = set.scrub_bytes(&bytes);
    ctx.write_output(STREAM_OUT, &sent)?;
    Ok(FileReadResult {
        stat: rt.stat(&io_st),
        sha256: Sha256Hex::of(&sent),
        size: sent.len() as u64,
        redactions: set.redactions(),
        scrub_incomplete: secrets.is_incomplete(),
    })
}

// ---------------------------------------------------------------------------
// file.write
// ---------------------------------------------------------------------------

/// Whether a CAS failure may carry the existing file's sha256 (§8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Disclose {
    /// `stale_read.actual` is the existing file's sha256; a create that
    /// loses the race on its name reports the winner's.
    Hash,
    /// No hash leaves the op: `stale_read.actual` is `present`, and a lost
    /// create race is `conflict`, reason `exists`.
    Never,
    /// [`Disclose::Hash`] unless the existing file holds a private key
    /// (`secret_content`): then the write is `denied`, since any comparison
    /// against it would be a content oracle, and a lost create race reports
    /// `present`. The plain `file.write`.
    HashUnlessKey,
}

/// The outcome of a CAS write, shared by `file.write`, `secret.set` and
/// `secret.env_set`.
pub(super) struct Written {
    pub created: bool,
    pub sha256: Sha256Hex,
    pub before: Option<Stat>,
    pub after: Stat,
}

/// Create or edit the file `located` names with `content`, under `expect`
/// (§7.4, §7.6). `requested` applies to a create only; `default_mode`
/// overrides the §7.3 file default when given (`secret.set`).
///
/// The caller holds the lock. With [`Disclose::Hash`], `stale_read.actual`
/// carries the existing file's sha256 (§8.1 allows it for `secret.set` and
/// the plain `file.write`); with [`Disclose::Never`] nothing about the
/// content leaves, so a caller on a read-floored path must pass it, and must
/// have refused `Expect::Sha256` already (the comparison itself is an oracle).
#[allow(
    clippy::too_many_arguments,
    reason = "one CAS routine shared by three ops; a struct would only rename the arguments"
)]
pub(super) fn write_cas(
    rt: &Runtime,
    located: &Located,
    target: &str,
    expect: &Expect,
    requested: &Requested<'_>,
    default_mode: Option<u32>,
    content: &[u8],
    disclose: Disclose,
) -> Result<Written, HelperError> {
    let existing = located.stat().map_err(|e| helper_error(e, target))?;
    match existing {
        None => {
            if let Expect::Sha256(h) = expect {
                return Err(helper_error(
                    FsOpError::StaleRead {
                        expected: h.to_string(),
                        actual: "absent".to_string(),
                    },
                    target,
                ));
            }
            let parent = located.parent_stat().map_err(|e| helper_error(e, target))?;
            let attrs = new_object_attrs(
                &parent,
                requested,
                false,
                default_mode.unwrap_or_else(|| default_mode_for(parent.st_mode, false)),
                &rt.accounts,
            )
            .map_err(|e| helper_error(e, target))?;
            let st = match create_file(located, content, attrs) {
                Ok(st) => st,
                Err(FsOpError::Exists { what }) => {
                    // Raced: something appeared under the name. Report what
                    // is there now as the CAS failure it is, hashing only
                    // where the op may disclose a hash.
                    return Err(match disclose {
                        Disclose::Hash => helper_error(
                            FsOpError::StaleRead {
                                expected: "absent".to_string(),
                                actual: existing_sha(located, target, false)?,
                            },
                            target,
                        ),
                        Disclose::HashUnlessKey => helper_error(
                            FsOpError::StaleRead {
                                expected: "absent".to_string(),
                                actual: existing_sha(located, target, true)?,
                            },
                            target,
                        ),
                        Disclose::Never => helper_error(FsOpError::Exists { what }, target),
                    });
                }
                Err(e) => return Err(helper_error(e, target)),
            };
            Ok(Written {
                created: true,
                sha256: Sha256Hex::of(content),
                before: None,
                after: rt.stat(&st),
            })
        }
        Some(_) => {
            if !requested.is_empty() {
                return Err(schema(
                    "owner",
                    "owner, group and mode apply to a create only; the file exists",
                ));
            }
            let fd = located
                .open(PATH_NOFOLLOW, "the file")
                .map_err(|e| helper_error(e, target))?;
            let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, target))?;
            let verified =
                Verified::regular(fd, st, "the target").map_err(|e| helper_error(e, target))?;
            verified
                .refuse_setid()
                .map_err(|e| helper_error(e, target))?;
            // One writer at a time between the compare and the write: a second
            // writer with the same expected hash waits here, then reads the
            // new content and gets `stale_read`.
            let _file_lock = verified
                .lock_exclusive(FILE_LOCK_WAIT)
                .map_err(|e| helper_error(e, target))?;
            let (bytes, current) = verified
                .read_all("the file")
                .map_err(|e| helper_error(e, target))?;
            if disclose == Disclose::HashUnlessKey {
                refuse_key_content(
                    &bytes,
                    target,
                    "file.write cannot replace it, as a comparison against it would be a content oracle",
                )?;
            }
            let actual = || match disclose {
                Disclose::Hash | Disclose::HashUnlessKey => current.to_string(),
                Disclose::Never => "present".to_string(),
            };
            match expect {
                Expect::Absent => {
                    return Err(helper_error(
                        FsOpError::StaleRead {
                            expected: "absent".to_string(),
                            actual: actual(),
                        },
                        target,
                    ));
                }
                Expect::Sha256(h) if *h != current => {
                    return Err(helper_error(
                        FsOpError::StaleRead {
                            expected: h.to_string(),
                            actual: actual(),
                        },
                        target,
                    ));
                }
                Expect::Sha256(_) => {}
            }
            let after = verified
                .write(content)
                .map_err(|e| helper_error(e, target))?;
            Ok(Written {
                created: false,
                sha256: Sha256Hex::of(content),
                before: Some(rt.stat(&verified.st)),
                after: rt.stat(&after),
            })
        }
    }
}

/// The sha256 of whatever regular file is under `located` now, for a
/// `stale_read` after a create race; `"present"` when it is not a readable
/// regular file, or, with `unless_key`, when it holds a private key.
fn existing_sha(located: &Located, target: &str, unless_key: bool) -> Result<String, HelperError> {
    let fd = located
        .open(PATH_NOFOLLOW, "the file")
        .map_err(|e| helper_error(e, target))?;
    let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, target))?;
    if kind_of(st.st_mode) != Kind::File {
        return Ok("present".to_string());
    }
    let io =
        crate::fsops::fixed::reopen(&fd, OFlags::RDONLY).map_err(|e| helper_error(e, target))?;
    match read_bounded(io.as_fd(), "the file", MAX_FILE_BYTES) {
        Ok(bytes) if unless_key && holds_private_key(&bytes) => Ok("present".to_string()),
        Ok(bytes) => Ok(Sha256Hex::of(&bytes).to_string()),
        Err(_) => Ok("present".to_string()),
    }
}

fn write(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: FileWriteParams,
) -> Result<FileWriteResult, HelperError> {
    let c = check_fs(rt, &p.path, Operation::Mutate, &Caller::of(&p.role))?;
    if c.floor == Some(FloorRule::SecretDir) {
        return Err(denied(
            FloorRule::SecretDir.id(),
            &c.target(),
            "file.write is refused under a project's secrets directory; use secret.set",
        ));
    }
    // On a read-floored path (`secret_name`), a sha256 comparison would be a
    // content oracle: only `expect.absent` is accepted, and no hash leaves.
    let disclose = if c.write_only() {
        if let (Some(rule), Expect::Sha256(_)) = (c.floor, &p.expect) {
            return Err(denied(
                rule.id(),
                &c.target(),
                "file.write on a write-only path accepts expect.absent only",
            ));
        }
        Disclose::Never
    } else if rt.policy.redacts(&c.abs) {
        // A redacted file is read masked and edited through the controller,
        // which needs its hash: the read exemption above, for the write.
        Disclose::Hash
    } else {
        Disclose::HashUnlessKey
    };
    if let Some(m) = p.mode {
        validate_mode(m.bits(), false).map_err(|e| helper_error(e, &c.target()))?;
    }
    let target = c.target();
    // Nothing irreversible before the stream has fully arrived (§4.3).
    let content = ctx.read_input(&p.content)?;
    let _scope = rt.locker.scope(ctx, &c.mutation_keys())?;
    let located = locate(c.root, &c.rel).map_err(|e| helper_error(e, &target))?;
    let requested = Requested {
        owner: p.owner.as_ref(),
        group: p.group.as_ref(),
        mode: p.mode,
    };
    let w = write_cas(
        rt, &located, &target, &p.expect, &requested, None, &content, disclose,
    )?;
    Ok(FileWriteResult {
        created: w.created,
        sha256: w.sha256,
        before: w.before,
        after: Some(w.after),
    })
}

// ---------------------------------------------------------------------------
// file.attrs
// ---------------------------------------------------------------------------

fn attrs(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: FileAttrsParams,
) -> Result<Mutated, HelperError> {
    if p.owner.is_none() && p.group.is_none() && p.mode.is_none() {
        return Err(schema(
            "owner",
            "at least one of owner, group or mode is required",
        ));
    }
    let c = check_fs(rt, &p.path, Operation::Mutate, &Caller::of(&p.role))?;
    let target = c.target();
    // The lock first, then the resolution it protects (as file.write).
    let _scope = rt.locker.scope(ctx, &c.mutation_keys())?;
    let (fd, st) = open_path(c.root, &c.rel).map_err(|e| helper_error(e, &target))?;
    let kind = kind_of(st.st_mode);
    match kind {
        Kind::File | Kind::Dir => {}
        Kind::Symlink => return Err(helper_error(FsOpError::Symlink, &target)),
        // A device, FIFO or socket: changing its ids or mode is not a file
        // operation this helper offers.
        Kind::Other => {
            return Err(helper_error(
                FsOpError::WrongKind {
                    what: "the target",
                    expected: "regular file or directory",
                    found: kind,
                },
                &target,
            ));
        }
    }
    let is_dir = kind == Kind::Dir;
    if !is_dir && st.st_nlink > 1 {
        return Err(helper_error(
            FsOpError::Hardlinked {
                nlink: crate::fsops::stat::nlink(&st),
            },
            &target,
        ));
    }
    if let Some(m) = p.mode {
        validate_mode(m.bits(), is_dir).map_err(|e| helper_error(e, &target))?;
    }
    let uid = p
        .owner
        .as_ref()
        .map(|a| rt.accounts.resolve_owner(a))
        .transpose()
        .map_err(|e| helper_error(e, &target))?;
    let gid = p
        .group
        .as_ref()
        .map(|a| rt.accounts.resolve_group(a))
        .transpose()
        .map_err(|e| helper_error(e, &target))?;
    if uid.is_some() || gid.is_some() {
        rustix::fs::chownat(
            &fd,
            "",
            uid.map(Uid::from_raw),
            gid.map(Gid::from_raw),
            AtFlags::EMPTY_PATH,
        )
        .map_err(|e| helper_error(FsOpError::syscall("fchownat", e), &target))?;
    }
    if let Some(m) = p.mode {
        crate::fsops::fixed::chmod_via_proc(&fd, m.bits()).map_err(|e| helper_error(e, &target))?;
    }
    let after = fstat(fd.as_fd()).map_err(|e| helper_error(e, &target))?;
    Ok(Mutated {
        before: Some(rt.stat(&st)),
        after: Some(rt.stat(&after)),
    })
}

// ---------------------------------------------------------------------------
// file.remove
// ---------------------------------------------------------------------------

fn remove(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: FileRemoveParams,
) -> Result<Mutated, HelperError> {
    let c = check_fs(rt, &p.path, Operation::Mutate, &Caller::of(&p.role))?;
    let target = c.target();
    // On a read-floored file, `any` is the only form: a sha256 comparison
    // would be a content oracle.
    if let (Some(rule), RemoveExpect::Sha256(_)) = (c.floor, &p.expect)
        && c.write_only()
    {
        return Err(denied(
            rule.id(),
            &target,
            "file.remove on a write-only path accepts expect.any only",
        ));
    }
    let located = locate(c.root, &c.rel).map_err(|e| helper_error(e, &target))?;
    let fd = located
        .open(PATH_NOFOLLOW, "the file")
        .map_err(|e| helper_error(e, &target))?;
    let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, &target))?;
    let verified = Verified::regular(fd, st, "the target").map_err(|e| helper_error(e, &target))?;
    let _scope = rt.locker.scope(ctx, &c.mutation_keys())?;
    // Under the lock: the name must still be the verified inode.
    let now = located
        .stat()
        .map_err(|e| helper_error(e, &target))?
        .ok_or_else(|| helper_error(FsOpError::NotFound { what: "the file" }, &target))?;
    if !same_inode(&now, &verified.st) {
        return Err(helper_error(FsOpError::Changed, &target));
    }
    let _file_lock = if matches!(p.expect, RemoveExpect::Sha256(_)) {
        Some(
            verified
                .lock_exclusive(FILE_LOCK_WAIT)
                .map_err(|e| helper_error(e, &target))?,
        )
    } else {
        None
    };
    if let RemoveExpect::Sha256(h) = &p.expect {
        let (bytes, current) = verified
            .read_all("the file")
            .map_err(|e| helper_error(e, &target))?;
        refuse_key_content(
            &bytes,
            &target,
            "file.remove accepts expect.any only, as a sha256 comparison would be a content oracle",
        )?;
        if *h != current {
            return Err(helper_error(
                FsOpError::StaleRead {
                    expected: h.to_string(),
                    actual: current.to_string(),
                },
                &target,
            ));
        }
    }
    unlink(&located.parent, &located.name).map_err(|e| helper_error(e, &target))?;
    Ok(Mutated {
        before: Some(rt.stat(&verified.st)),
        after: None,
    })
}

// ---------------------------------------------------------------------------
// file.rename
// ---------------------------------------------------------------------------

fn rename(
    rt: &Runtime,
    ctx: &mut CallContext<'_>,
    p: FileRenameParams,
) -> Result<Mutated, HelperError> {
    let from = check_fs(rt, &p.from, Operation::Mutate, &Caller::of(&p.role))?;
    let to = check_fs(rt, &p.to, Operation::Mutate, &Caller::of(&p.role))?;
    // Judged on where each side resolved: an absolute path inside a root is
    // that root's path, and the host's `/` is a root of its own.
    if !std::ptr::eq(from.root, to.root) {
        return Err(schema("to", "from and to must name the same root"));
    }
    let from_target = from.target();
    let to_target = to.target();
    // Secrets are never renamed (§8): a read-floored source must not become
    // readable under another name, and a floored destination must not be
    // given content outside `secret.*`. Either side on the read floor refuses.
    for side in [&from, &to] {
        if let Some(rule) = side.floor
            && side.write_only()
        {
            return Err(denied(
                rule.id(),
                &side.target(),
                format!(
                    "file.rename is refused on a {rule} path; secrets are managed through secret.* and file.remove"
                ),
            ));
        }
    }
    let src = locate(from.root, &from.rel).map_err(|e| helper_error(e, &from_target))?;
    let fd = src
        .open(PATH_NOFOLLOW, "the file")
        .map_err(|e| helper_error(e, &from_target))?;
    let st = fstat(fd.as_fd()).map_err(|e| helper_error(e, &from_target))?;
    let verified =
        Verified::regular(fd, st, "the source").map_err(|e| helper_error(e, &from_target))?;
    let dst = locate(to.root, &to.rel).map_err(|e| helper_error(e, &to_target))?;

    let mut keys = KeySet::new();
    keys.extend(&from.mutation_keys());
    keys.extend(&to.mutation_keys());
    let _scope = rt.locker.scope(ctx, &keys)?;

    let now = src
        .stat()
        .map_err(|e| helper_error(e, &from_target))?
        .ok_or_else(|| helper_error(FsOpError::NotFound { what: "the file" }, &from_target))?;
    if !same_inode(&now, &verified.st) {
        return Err(helper_error(FsOpError::Changed, &from_target));
    }
    // A private key keeps its floor wherever it goes (`secret_content` is
    // judged on the bytes at every read), but a key is still never renamed:
    // the rule matches the name floors above. The sniff is bounded by
    // `SNIFF_MAX_BYTES`; a larger file is one no op ever returns whole, so it
    // is renamed unjudged.
    match verified.read_all("the source") {
        Ok((bytes, _)) => refuse_key_content(
            &bytes,
            &from_target,
            "file.rename is refused; secrets are managed through secret.* and file.remove",
        )?,
        Err(FsOpError::TooLarge { .. }) => {}
        Err(e) => return Err(helper_error(e, &from_target)),
    }
    match rustix::fs::renameat_with(
        &src.parent,
        &src.name,
        &dst.parent,
        &dst.name,
        RenameFlags::NOREPLACE,
    ) {
        Ok(()) => {}
        Err(Errno::EXIST | Errno::NOTEMPTY) => {
            return Err(helper_error(
                FsOpError::Exists {
                    what: "the destination",
                },
                &to_target,
            ));
        }
        Err(Errno::XDEV) => return Err(helper_error(FsOpError::CrossDevice, &to_target)),
        Err(e) => return Err(helper_error(FsOpError::syscall("renameat2", e), &to_target)),
    }
    let after = dst
        .stat()
        .map_err(|e| helper_error(e, &to_target))?
        .map(|s| rt.stat(&s));
    Ok(Mutated {
        before: Some(rt.stat(&verified.st)),
        after,
    })
}
