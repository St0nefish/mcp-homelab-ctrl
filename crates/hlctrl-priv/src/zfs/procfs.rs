//! `/proc`, reached from one directory fd (§6.4: `/proc/self/*`,
//! `/proc/<pid>/*` and `/proc/fs/nfsd/*` are fixed paths).
//!
//! [`ProcRoot::open`] is the one path-taking call: it opens the base
//! (`/proc` in production, a tempdir in tests) through `fsops::fixed`.
//! Everything else is an `*at` call on that fd with a relative name this
//! module or its caller composed from fixed words and numbers (a pid, a
//! client id) — never a caller string.

use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicU32, Ordering};

use rustix::fs::{AtFlags, Dev, Mode, OFlags, Stat, StatxFlags};
use rustix::io::Errno;

use crate::fsops::FsOpError;
use crate::fsops::dir::{Entries, read_entries};
use crate::fsops::fixed;

/// The production base.
pub const PROC: &str = "/proc";

/// `/proc` as a directory fd.
#[derive(Debug)]
pub struct ProcRoot {
    fd: OwnedFd,
    /// How many calls were refused (`EACCES`) past every try.
    lasting: AtomicU32,
}

/// The buffers [`ProcRoot::read_lines`] reads through, kept by the caller so
/// a scan of many files allocates them once.
#[derive(Debug, Default)]
pub struct LineBuf {
    /// One `read`'s worth of bytes; sized on first use.
    buf: Vec<u8>,
    /// A partial line, carried across reads. It never holds a `\n`.
    pending: Vec<u8>,
}

impl LineBuf {
    /// The size of one `read`.
    const READ: usize = 64 * 1024;

    pub fn new() -> Self {
        Self::default()
    }
}

/// Why [`ProcRoot::read_lines`] stopped.
#[derive(Debug)]
pub enum LinesError<E> {
    /// Reading the file failed, or a line is over its bound.
    Fs(FsOpError),
    /// The per-line callback refused a line.
    Line(E),
}

impl<E> From<FsOpError> for LinesError<E> {
    fn from(e: FsOpError) -> Self {
        Self::Fs(e)
    }
}

/// `ENOENT` and `ESRCH`: the file, or the process, is gone.
fn gone(e: Errno) -> bool {
    matches!(e, Errno::NOENT | Errno::SRCH)
}

/// The pauses between the tries of a `/proc/<pid>` call that root was refused
/// (`EACCES`): about a quarter of a second in all.
const ACCESS_PAUSES_MS: [u64; 8] = [1, 2, 4, 8, 16, 32, 64, 128];

/// How many lasting refusals one [`ProcRoot`] waits out. Past it a refused
/// call is not tried again, so a walk over many processes root is refused
/// waits about four seconds in all, not a quarter of a second for each.
const LASTING_MAX: u32 = 16;

/// `op`, tried again after each of [`ACCESS_PAUSES_MS`] while it fails
/// `EACCES` and `root` holds.
///
/// Root is refused another process's `/proc` entries (the ptrace check) only
/// when it lacks `CAP_SYS_PTRACE` and the process is not dumpable or holds
/// credentials root's do not cover. In a container without that capability
/// this is the `runc:[2:INIT]` of a `docker exec` (a healthcheck, say): runc
/// makes itself non-dumpable while it joins the container and the exec of the
/// command ends it a few milliseconds later. A refusal that outlasts the tries
/// is returned. Not root, the refusal is lasting (another uid's process), so it
/// is returned at once.
fn retry_access<T>(
    root: bool,
    pause: impl Fn(std::time::Duration),
    mut op: impl FnMut() -> rustix::io::Result<T>,
) -> rustix::io::Result<T> {
    let mut r = op();
    if !root {
        return r;
    }
    for ms in ACCESS_PAUSES_MS {
        if !matches!(r, Err(Errno::ACCESS)) {
            break;
        }
        pause(std::time::Duration::from_millis(ms));
        r = op();
    }
    r
}

impl ProcRoot {
    /// [`retry_access`] as root when the helper is, sleeping between tries,
    /// until [`LASTING_MAX`] calls were refused past every try.
    fn with_access_retry<T>(
        &self,
        op: impl FnMut() -> rustix::io::Result<T>,
    ) -> rustix::io::Result<T> {
        let wait = rustix::process::geteuid().is_root()
            && self.lasting.load(Ordering::Relaxed) < LASTING_MAX;
        let r = retry_access(wait, std::thread::sleep, op);
        if matches!(r, Err(Errno::ACCESS)) {
            self.lasting.fetch_add(1, Ordering::Relaxed);
        }
        r
    }

    /// Open `base` (`/proc`, or a test's stand-in).
    ///
    /// # Errors
    ///
    /// [`FsOpError::Syscall`].
    pub fn open(base: &str) -> Result<Self, FsOpError> {
        fixed::open_nofollow(base, OFlags::PATH | OFlags::DIRECTORY)
            .map(|fd| Self {
                fd,
                lasting: AtomicU32::new(0),
            })
            .map_err(|e| FsOpError::syscall("open(/proc)", e))
    }

    fn open_at(&self, rel: &str, flags: OFlags) -> Result<Option<OwnedFd>, FsOpError> {
        match self.with_access_retry(|| {
            rustix::fs::openat(
                self.fd.as_fd(),
                rel,
                flags | OFlags::CLOEXEC | OFlags::NOCTTY,
                Mode::empty(),
            )
        }) {
            Ok(fd) => Ok(Some(fd)),
            Err(e) if gone(e) => Ok(None),
            Err(e) => Err(FsOpError::syscall("openat(/proc)", e)),
        }
    }

    /// Read `rel` whole, up to `max` bytes; `None` when it (or its process)
    /// is gone.
    ///
    /// # Errors
    ///
    /// [`FsOpError::TooLarge`] past `max`; [`FsOpError::Syscall`].
    pub fn read(&self, rel: &str, max: usize) -> Result<Option<Vec<u8>>, FsOpError> {
        let Some(fd) = self.open_at(rel, OFlags::RDONLY)? else {
            return Ok(None);
        };
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match rustix::io::read(&fd, &mut buf) {
                Ok(0) => return Ok(Some(out)),
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if out.len() > max {
                        return Err(FsOpError::TooLarge {
                            what: "proc_file",
                            size: out.len() as u64,
                            max: max as u64,
                        });
                    }
                }
                Err(Errno::INTR) => {}
                Err(e) if gone(e) => return Ok(None),
                Err(e) => return Err(FsOpError::syscall("read(/proc)", e)),
            }
        }
    }

    /// Read `rel` line by line, handing each line to `each` without its line
    /// ending ([`crate::line::strip_line_ending_bytes`] decides what that
    /// is). There is no bound on the file, only on one line: a line longer
    /// than `max_line` bytes (its line ending excluded) is an error, never
    /// split or truncated. `None` when the file (or its process) is gone,
    /// before or while it is read; lines already handed over then describe
    /// something that no longer exists, and the caller discards them. The
    /// reading goes through `bufs`, which carries nothing from one call to
    /// the next.
    ///
    /// # Errors
    ///
    /// [`LinesError::Fs`]: [`FsOpError::TooLarge`] for a line past
    /// `max_line`, [`FsOpError::Syscall`]. [`LinesError::Line`]: the first
    /// error `each` returned; nothing more is read.
    pub fn read_lines<E>(
        &self,
        rel: &str,
        max_line: usize,
        bufs: &mut LineBuf,
        mut each: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<Option<()>, LinesError<E>> {
        let Some(fd) = self.open_at(rel, OFlags::RDONLY)? else {
            return Ok(None);
        };
        let too_long = |size: usize| {
            LinesError::Fs(FsOpError::TooLarge {
                what: "proc_line",
                size: size as u64,
                max: max_line as u64,
            })
        };
        let LineBuf { buf, pending } = bufs;
        buf.resize(LineBuf::READ, 0);
        pending.clear();
        loop {
            let n = match rustix::io::read(&fd, &mut buf[..]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(Errno::INTR) => continue,
                Err(e) if gone(e) => return Ok(None),
                Err(e) => return Err(FsOpError::syscall("read(/proc)", e).into()),
            };
            let mut chunk = &buf[..n];
            while let Some(at) = chunk.iter().position(|&b| b == b'\n') {
                let (head, rest) = chunk.split_at(at + 1);
                chunk = rest;
                let line: &[u8] = if pending.is_empty() {
                    head
                } else {
                    pending.extend_from_slice(head);
                    &pending[..]
                };
                let line = crate::line::strip_line_ending_bytes(line);
                if line.len() > max_line {
                    return Err(too_long(line.len()));
                }
                each(line).map_err(LinesError::Line)?;
                pending.clear();
            }
            pending.extend_from_slice(chunk);
            // One byte of slack: the line's `\r`, if its `\n` is still to
            // come.
            if pending.len() > max_line + 1 {
                return Err(too_long(pending.len()));
            }
        }
        if !pending.is_empty() {
            // The last line, with no line ending.
            if pending.len() > max_line {
                return Err(too_long(pending.len()));
            }
            each(&pending[..]).map_err(LinesError::Line)?;
        }
        Ok(Some(()))
    }

    /// `stat` `rel`, following a final (magic) link: `<pid>/cwd` is the
    /// directory the process is in. `None` when gone. As root, an `EACCES` is
    /// tried again for a moment ([`retry_access`]), as is every `*at` call here.
    ///
    /// # Errors
    ///
    /// [`FsOpError::Syscall`] (`EACCES` included).
    pub fn stat(&self, rel: &str) -> Result<Option<Stat>, FsOpError> {
        match self.with_access_retry(|| rustix::fs::statat(self.fd.as_fd(), rel, AtFlags::empty()))
        {
            Ok(st) => Ok(Some(st)),
            Err(e) if gone(e) => Ok(None),
            Err(e) => Err(FsOpError::syscall("stat(/proc)", e)),
        }
    }

    /// The device of what `rel` leads to, a final (magic) link followed, and
    /// nothing else of it: the same value as [`stat`](Self::stat)'s `st_dev`.
    /// `None` when gone.
    ///
    /// It is `statx` with an empty mask. The kernel always fills the device
    /// in, and a filesystem asked for no attribute need not read the inode:
    /// FUSE refuses (`EACCES`) every caller outside the user namespace a
    /// mount was made in, host root included, unless the mask is empty. So a
    /// process whose cwd is on such a mount can still be told from one on
    /// the filesystem a scan looks for.
    ///
    /// # Errors
    ///
    /// [`FsOpError::Syscall`] (`EACCES` included: following the link is
    /// still subject to the ptrace check).
    pub fn device(&self, rel: &str) -> Result<Option<Dev>, FsOpError> {
        match self.with_access_retry(|| {
            rustix::fs::statx(self.fd.as_fd(), rel, AtFlags::empty(), StatxFlags::empty())
        }) {
            Ok(st) => Ok(Some(rustix::fs::makedev(
                st.stx_dev_major,
                st.stx_dev_minor,
            ))),
            Err(e) if gone(e) => Ok(None),
            Err(e) => Err(FsOpError::syscall("statx(/proc)", e)),
        }
    }

    /// The target of the link `rel` (`<pid>/cwd`), every byte of it; `None`
    /// when gone.
    ///
    /// # Errors
    ///
    /// [`FsOpError::Syscall`] (`EACCES` included).
    pub fn read_link(&self, rel: &str) -> Result<Option<Vec<u8>>, FsOpError> {
        match self.with_access_retry(|| rustix::fs::readlinkat(self.fd.as_fd(), rel, Vec::new())) {
            Ok(s) => Ok(Some(s.into_bytes())),
            Err(e) if gone(e) => Ok(None),
            Err(e) => Err(FsOpError::syscall("readlink(/proc)", e)),
        }
    }

    /// At most `max` entries of the directory `rel`; `None` when it does not
    /// exist.
    ///
    /// # Errors
    ///
    /// [`FsOpError::Syscall`].
    pub fn list(&self, rel: &str, max: usize) -> Result<Option<Entries>, FsOpError> {
        let Some(fd) = self.open_at(rel, OFlags::RDONLY | OFlags::DIRECTORY)? else {
            return Ok(None);
        };
        read_entries(fd.as_fd(), max).map(Some)
    }

    /// Write `bytes` to `rel` in one `write`; `None` when the file does not
    /// exist. A short write is an error: the kernel files written here parse
    /// one write as one command.
    ///
    /// # Errors
    ///
    /// [`FsOpError::Syscall`].
    pub fn write(&self, rel: &str, bytes: &[u8]) -> Result<Option<()>, FsOpError> {
        let Some(fd) = self.open_at(rel, OFlags::WRONLY)? else {
            return Ok(None);
        };
        loop {
            match rustix::io::write(&fd, bytes) {
                Ok(n) if n == bytes.len() => return Ok(Some(())),
                Ok(_) => return Err(FsOpError::syscall("write(/proc)", Errno::IO)),
                Err(Errno::INTR) => {}
                Err(e) => return Err(FsOpError::syscall("write(/proc)", e)),
            }
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]
mod tests {
    use super::*;

    type Lines = Result<Option<Vec<Vec<u8>>>, LinesError<()>>;

    /// `retry_access` over `answers` in turn: the result, the calls made and
    /// the pauses taken.
    fn retried(
        root: bool,
        answers: &[rustix::io::Result<()>],
    ) -> (rustix::io::Result<()>, usize, usize) {
        let calls = std::cell::Cell::new(0);
        let pauses = std::cell::Cell::new(0);
        let r = retry_access(
            root,
            |_| pauses.set(pauses.get() + 1),
            || {
                let i = calls.get();
                calls.set(i + 1);
                answers[i.min(answers.len() - 1)]
            },
        );
        (r, calls.get(), pauses.get())
    }

    #[test]
    fn root_tries_a_refused_proc_call_again_until_it_passes() {
        let a = Err(Errno::ACCESS);
        assert_eq!(retried(true, &[a, a, Ok(())]), (Ok(()), 3, 2));
        assert_eq!(
            retried(true, &[a, Err(Errno::SRCH)]),
            (Err(Errno::SRCH), 2, 1)
        );
    }

    #[test]
    fn a_lasting_refusal_is_returned_after_the_tries() {
        let n = ACCESS_PAUSES_MS.len();
        assert_eq!(
            retried(true, &[Err(Errno::ACCESS)]),
            (Err(Errno::ACCESS), n + 1, n)
        );
        assert!(ACCESS_PAUSES_MS.iter().sum::<u64>() <= 300);
    }

    #[test]
    fn not_root_or_another_error_is_returned_at_once() {
        assert_eq!(
            retried(false, &[Err(Errno::ACCESS), Ok(())]),
            (Err(Errno::ACCESS), 1, 0)
        );
        assert_eq!(
            retried(true, &[Err(Errno::PERM), Ok(())]),
            (Err(Errno::PERM), 1, 0)
        );
        assert_eq!(retried(true, &[Ok(())]), (Ok(()), 1, 0));
    }

    /// The device lookup answers what `stat` does, across filesystems and
    /// through a link; a missing entry is `None`, a refusal an error of its
    /// own call.
    #[test]
    fn the_device_is_the_one_stat_reports() {
        let dir = tempfile::tempdir().unwrap();
        let root = ProcRoot::open(dir.path().to_str().unwrap()).unwrap();
        let targets = ["/", "/proc", "/dev", "/dev/shm", "/sys", "/tmp"];
        let mut seen = std::collections::BTreeSet::new();
        for (i, t) in targets.iter().enumerate() {
            let link = format!("l{i}");
            std::os::unix::fs::symlink(t, dir.path().join(&link)).unwrap();
            let stat = root.stat(&link).unwrap().map(|s| s.st_dev);
            assert_eq!(root.device(&link).unwrap(), stat, "{t}");
            seen.extend(stat);
        }
        assert!(seen.len() > 1, "more than one filesystem was compared");
        assert_eq!(root.device("nope").unwrap(), None);
        // The kernel's own magic links.
        let proc = ProcRoot::open(PROC).unwrap();
        for l in ["self/cwd", "self/root", "self/exe"] {
            assert_eq!(
                proc.device(l).unwrap(),
                proc.stat(l).unwrap().map(|s| s.st_dev),
                "{l}"
            );
        }
    }

    #[test]
    fn a_refused_device_lookup_names_its_syscall_and_is_counted() {
        if rustix::process::geteuid().is_root() {
            return crate::test_require::skip("an unprivileged uid (root is refused nothing)");
        }
        let dir = tempfile::tempdir().unwrap();
        crate::zfs::test_support::refuse(dir.path(), "x");
        let root = ProcRoot::open(dir.path().to_str().unwrap()).unwrap();
        match root.device("x").unwrap_err() {
            FsOpError::Syscall { syscall, errno } => {
                assert_eq!((syscall, errno), ("statx(/proc)", Errno::ACCESS));
            }
            e => panic!("{e:?}"),
        }
        assert!(root.stat("x").is_err());
        assert_eq!(root.lasting.load(Ordering::Relaxed), 2);
    }

    fn lines_of(content: &[u8], max_line: usize) -> Lines {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f"), content).unwrap();
        let root = ProcRoot::open(dir.path().to_str().unwrap()).unwrap();
        let mut out = Vec::new();
        root.read_lines("f", max_line, &mut LineBuf::new(), |l| {
            out.push(l.to_vec());
            Ok(())
        })
        .map(|o| o.map(|()| out))
    }

    #[test]
    fn read_lines_strips_one_line_ending_and_keeps_the_rest() {
        let got = lines_of(b"a\nb \r\r\n\nc", 16).unwrap().unwrap();
        assert_eq!(
            got,
            vec![b"a".to_vec(), b"b \r".to_vec(), Vec::new(), b"c".to_vec()]
        );
    }

    #[test]
    fn read_lines_has_no_file_bound_only_a_line_bound() {
        // Well past one read buffer, every line within the bound.
        let mut big = Vec::new();
        for _ in 0..100_000 {
            big.extend_from_slice(b"0123456789\r\n");
        }
        let got = lines_of(&big, 10).unwrap().unwrap();
        assert_eq!(got.len(), 100_000);
        assert!(got.iter().all(|l| l == b"0123456789"));
        // One byte over, terminated or not, is refused.
        for bad in [&b"01234567890\n"[..], b"01234567890"] {
            assert!(matches!(
                lines_of(bad, 10),
                Err(LinesError::Fs(FsOpError::TooLarge { .. }))
            ));
        }
    }

    #[test]
    fn read_lines_of_a_missing_file_is_none_and_a_callback_error_stops() {
        let dir = tempfile::tempdir().unwrap();
        let root = ProcRoot::open(dir.path().to_str().unwrap()).unwrap();
        assert!(matches!(
            root.read_lines("nope", 8, &mut LineBuf::new(), |_| Ok::<(), ()>(())),
            Ok(None)
        ));
        std::fs::write(dir.path().join("f"), b"a\nb\n").unwrap();
        let mut seen = 0;
        let r = root.read_lines("f", 8, &mut LineBuf::new(), |_| {
            seen += 1;
            Err("stop")
        });
        assert!(matches!(r, Err(LinesError::Line("stop"))));
        assert_eq!(seen, 1);
    }

    /// One `LineBuf` across files: the partial line a refused reading left
    /// behind never reaches the next file's first line.
    #[test]
    fn read_lines_reuses_its_buffers_and_carries_nothing_over() {
        let dir = tempfile::tempdir().unwrap();
        let root = ProcRoot::open(dir.path().to_str().unwrap()).unwrap();
        std::fs::write(dir.path().join("long"), b"0123456789abcdef").unwrap();
        std::fs::write(dir.path().join("f"), b"x\ny").unwrap();
        let mut bufs = LineBuf::new();
        assert!(matches!(
            root.read_lines("long", 4, &mut bufs, |_| Ok::<(), ()>(())),
            Err(LinesError::Fs(FsOpError::TooLarge { .. }))
        ));
        let mut out = Vec::new();
        root.read_lines("f", 4, &mut bufs, |l| {
            out.push(l.to_vec());
            Ok::<(), ()>(())
        })
        .unwrap()
        .unwrap();
        assert_eq!(out, vec![b"x".to_vec(), b"y".to_vec()]);
    }
}
