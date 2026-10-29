//! The fixed paths of §6.4: the only place in the crate that hands a path
//! string to the kernel.
//!
//! Everything else resolves from a root dirfd ([`super::resolve`]). What may
//! be named here is the closed list of §6.4 — the policy file, `/proc/self/*`,
//! `/proc/sys/fs/protected_hardlinks`, `/etc/passwd`, `/etc/group`,
//! `/etc/NIXOS`, `/run/hlctrl-priv/*` and the compiled-in program candidates
//! of §6.5 with their ancestors — plus their test-injected stand-ins. A caller that wants anything else is wrong, and `clippy.toml`
//! makes that a build error outside this module; `rustix::fs::CWD` is kept
//! out of the rest of the crate by `cwd_is_named_only_here` below.

#![allow(
    clippy::disallowed_methods,
    reason = "§6.4: this module is the crate's one site for fixed-path calls"
)]

use std::io::Read as _;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};

use rustix::fs::{AtFlags, Mode, OFlags, Stat};
use rustix::io::Errno;

use super::FsOpError;

/// `O_NOFOLLOW | O_CLOEXEC | O_NOCTTY`: the flags every fixed-path open
/// carries.
const BASE: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOCTTY);

/// Open a fixed path without following a final symlink.
pub fn open_nofollow(path: &str, flags: OFlags) -> Result<OwnedFd, Errno> {
    rustix::fs::open(path, flags | BASE, Mode::empty())
}

/// `lstat` a fixed path.
pub fn lstat(path: &str) -> Result<Stat, Errno> {
    rustix::fs::statat(rustix::fs::CWD, path, AtFlags::SYMLINK_NOFOLLOW)
}

/// Read a fixed regular file whole, refusing one over `max` bytes.
///
/// # Errors
///
/// [`FsOpError::Syscall`] for the open or read; [`FsOpError::WrongKind`]
/// when the path is not a regular file (a symlink fails the open with
/// `ELOOP`); [`FsOpError::TooLarge`] over `max`.
pub fn read_regular(path: &str, what: &'static str, max: u64) -> Result<Vec<u8>, FsOpError> {
    let fd = open_nofollow(path, OFlags::RDONLY).map_err(|e| FsOpError::syscall("open", e))?;
    let st = rustix::fs::fstat(&fd).map_err(|e| FsOpError::syscall("fstat", e))?;
    let kind = super::stat::kind_of(st.st_mode);
    if kind != crate::proto::types::Kind::File {
        return Err(FsOpError::WrongKind {
            what,
            expected: "regular file",
            found: kind,
        });
    }
    let size = u64::try_from(st.st_size).unwrap_or(0);
    if size > max {
        return Err(FsOpError::TooLarge { what, size, max });
    }
    let mut file = std::fs::File::from(fd);
    let mut buf = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    let mut limit = (&mut file).take(max + 1);
    limit
        .read_to_end(&mut buf)
        .map_err(|e| FsOpError::syscall("read", Errno::from_io_error(&e).unwrap_or(Errno::IO)))?;
    if buf.len() as u64 > max {
        return Err(FsOpError::TooLarge {
            what,
            size: buf.len() as u64,
            max,
        });
    }
    Ok(buf)
}

/// Open a compiled-in program candidate (§6.5) `O_PATH`, following
/// symlinks: the candidate lists name `/run/current-system/sw/bin/*` on
/// NixOS, which is a symlink chain into `/nix/store` by design. What the
/// chain reaches is then named by [`fd_real_path`] and checked component by
/// component with [`lstat`]. `path` is a `&'static str` from
/// `exec::program`'s candidate table, a test fixture, the credentials
/// symlink of `policy.sync`, whose resolution is checked the same way, a
/// staged `helper.update` release, or `/proc/self/exe` (`helper.update`'s
/// installed binary).
pub fn open_program_candidate(path: &str) -> Result<OwnedFd, Errno> {
    rustix::fs::open(
        path,
        OFlags::PATH | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
}

/// The kernel's name for the inode `fd` holds: `readlink(/proc/self/fd/N)`.
/// Used to canonicalize a program candidate (§6.5) and the credentials
/// symlink of `policy.sync`.
pub fn fd_real_path(fd: &impl AsFd) -> Result<std::ffi::OsString, Errno> {
    use std::os::unix::ffi::OsStringExt as _;
    rustix::fs::readlink(proc_fd_path(fd), Vec::new())
        .map(|c| std::ffi::OsString::from_vec(c.into_bytes()))
}

/// `/proc/self/fd/N` for `fd`.
pub fn proc_fd_path(fd: &impl AsFd) -> String {
    format!("/proc/self/fd/{}", fd.as_fd().as_raw_fd())
}

/// Re-open an `O_PATH` fd for I/O through `/proc/self/fd/N` (§6.1, "two
/// steps for regular files"). The caller has already `fstat`ed `fd` and
/// decided it is safe to open; this never follows a symlink, since the magic
/// link resolves to the very inode `fd` holds.
pub fn reopen(fd: &impl AsFd, flags: OFlags) -> Result<OwnedFd, FsOpError> {
    rustix::fs::open(
        proc_fd_path(fd),
        flags | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(|e| FsOpError::syscall("open(/proc/self/fd)", e))
}

/// `chmod` an `O_PATH` fd through `/proc/self/fd/N` (`fchmod` refuses an
/// `O_PATH` fd).
pub fn chmod_via_proc(fd: &impl AsFd, mode: u32) -> Result<(), FsOpError> {
    rustix::fs::chmodat(
        rustix::fs::CWD,
        proc_fd_path(fd),
        Mode::from_raw_mode(mode),
        AtFlags::empty(),
    )
    .map_err(|e| FsOpError::syscall("chmod", e))
}

/// `linkat(AT_EMPTY_PATH)` needs `CAP_DAC_READ_SEARCH`; without it (tests
/// run unprivileged) the kernel answers `ENOENT`. This is the documented
/// alternative: link the fd's magic link, following it.
pub fn link_via_proc(fd: &impl AsFd, parent: &impl AsFd, name: &str) -> Result<(), Errno> {
    rustix::fs::linkat(
        rustix::fs::CWD,
        proc_fd_path(fd),
        parent,
        name,
        AtFlags::SYMLINK_FOLLOW,
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    /// The `*at` calls take a dirfd, so `clippy.toml`'s ban on the absolute
    /// forms cannot see `statat(CWD, "/etc/x")`. This closes that gap: the
    /// crate names `CWD` only in this module and in the resolver's root open.
    #[test]
    fn cwd_is_named_only_here() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut offenders = Vec::new();
        let mut open_root_uses = 0;
        walk(&src, &mut |path, text| {
            let rel = path
                .strip_prefix(&src)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let uses = text.matches("CWD").count();
            match rel.as_str() {
                "fsops/fixed.rs" => {}
                "fsops/resolve.rs" => {
                    open_root_uses = uses;
                    let in_open_root = text
                        .split("fn open_root")
                        .nth(1)
                        .and_then(|after| after.split("\nfn ").next())
                        .map_or(0, |body| body.matches("CWD").count());
                    if uses != in_open_root {
                        offenders.push(rel);
                    }
                }
                _ if uses > 0 => offenders.push(rel),
                _ => {}
            }
        });
        assert_eq!(open_root_uses, 1, "open_root opens roots from CWD once");
        assert!(
            offenders.is_empty(),
            "CWD named outside fsops::fixed: {offenders:?}"
        );
    }

    /// §6.5: children are spawned by `exec` alone. `clippy.toml` bans
    /// `Command::new`, `pre_exec` and `process_group` outside its one allow;
    /// this closes what the method ban cannot see (an imported `Command`
    /// type, `CommandExt`, a `setsid`): none of them is named anywhere in
    /// the crate's sources outside `exec/`, test fixtures included.
    #[test]
    fn processes_are_spawned_only_in_exec() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut offenders = Vec::new();
        walk(&src, &mut |path, text| {
            let rel = path
                .strip_prefix(&src)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if rel.starts_with("exec/") || rel == "fsops/fixed.rs" {
                return;
            }
            let named = ["CommandExt", "pre_exec", "process_group", "setsid", "fork("]
                .iter()
                .any(|w| text.contains(w))
                || has_word(text, "Command");
            if named {
                offenders.push(rel);
            }
        });
        assert!(
            offenders.is_empty(),
            "process spawning outside exec: {offenders:?}"
        );
    }

    /// §6.5: `exec::Cmd::lit` takes `&'static str`, so only code writes an
    /// argv fragment. `clippy.toml` bans the `leak` methods; this closes the
    /// other ways to hold a runtime string for `'static`: a process-wide
    /// `OnceLock`, `LazyLock` or `OnceCell` of a `String`, anywhere in the
    /// sources.
    #[test]
    fn no_runtime_string_is_made_static() {
        // Spelled in pieces so this test does not find itself.
        let needles = [
            concat!("OnceLock", "<String>"),
            concat!("LazyLock", "<String>"),
            concat!("OnceCell", "<String>"),
            concat!("Box::", "leak"),
            concat!("String::", "leak"),
            concat!(".leak", "()"),
        ];
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut offenders = Vec::new();
        walk(&src, &mut |path, text| {
            let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            for n in needles {
                if compact.contains(n) {
                    offenders.push(format!("{}: {n}", path.display()));
                }
            }
        });
        assert!(offenders.is_empty(), "{offenders:?}");
    }

    /// `word` as a whole identifier (so `CommandFailed` does not count).
    fn has_word(text: &str, word: &str) -> bool {
        let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
        text.match_indices(word).any(|(i, _)| {
            let before = text[..i].chars().next_back();
            let after = text[i + word.len()..].chars().next();
            !before.is_some_and(ident) && !after.is_some_and(ident)
        })
    }

    fn walk(dir: &Path, f: &mut dyn FnMut(&Path, &str)) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, f);
            } else if path.extension().is_some_and(|e| e == "rs") {
                f(&path, &std::fs::read_to_string(&path).unwrap());
            }
        }
    }
}
