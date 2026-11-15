//! `lock.status` (§9.5): who holds what, from `/proc/locks`. Read-only; it
//! never takes a lock.

use std::collections::{BTreeMap, BTreeSet};

use super::file::{
    LockDirs, ParsedName, dev_ino, file_name, io_error, open_locks_dir, parse_file_name,
    read_hashed_name,
};
use super::key::LockTarget;
use super::record::{HolderRecord, live_records};
use crate::proto::error::HelperError;
use crate::proto::ops::{LockHolder, LockMode};

/// One `FLOCK` line of `/proc/locks`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ProcLock {
    pub mode: LockMode,
    pub pid: u32,
    pub major: u32,
    pub minor: u32,
    pub ino: u64,
}

/// Parse `/proc/locks`, keeping granted `FLOCK` entries only. A waiter
/// (`->`) holds nothing; POSIX, OFD and lease entries are not ours.
///
/// `1: FLOCK  ADVISORY  WRITE 1234 00:1a:5678 0 EOF`, with the device as
/// hex `major:minor` and the inode in decimal.
pub(crate) fn parse_proc_locks(text: &str) -> Vec<ProcLock> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split_ascii_whitespace();
            f.next()?; // "N:"
            if f.next()? != "FLOCK" {
                return None;
            }
            f.next()?; // ADVISORY
            let mode = match f.next()? {
                "WRITE" => LockMode::Ex,
                "READ" => LockMode::Sh,
                _ => return None,
            };
            let pid = f.next()?.parse().ok()?;
            let mut dev = f.next()?.split(':');
            let major = u32::from_str_radix(dev.next()?, 16).ok()?;
            let minor = u32::from_str_radix(dev.next()?, 16).ok()?;
            let ino = dev.next()?.parse().ok()?;
            dev.next().is_none().then_some(ProcLock {
                mode,
                pid,
                major,
                minor,
                ino,
            })
        })
        .collect()
}

/// How many consecutive reads of `/proc/locks` must give the same rows.
///
/// Two are not enough under heavy system-wide lock churn (a stress test took
/// a wrong answer from two agreeing reads in about one run in five): a read
/// that goes wrong at a page boundary goes wrong the same way often enough
/// that two in a row can agree. Each further agreeing read makes that
/// exponentially less likely.
const AGREEING_PROC_LOCKS_READS: usize = 5;

/// The most reads of `/proc/locks` spent looking for [`AGREEING_PROC_LOCKS_READS`]
/// that agree.
const MAX_PROC_LOCKS_READS: usize = 64;

/// The buffer size of the next read of `/proc/locks`, between 1 KiB and
/// 4 KiB and different for each read in the process.
///
/// A seq_file read returns whole rows until the caller's buffer or its own
/// page is full, so the buffer size decides where the page boundaries (the
/// places a concurrent change duplicates or skips a row) fall. With one fixed
/// size they fall next to the same rows read after read, and a row there is
/// wrong in read after read; varying the size moves them, so a row that one
/// read gets wrong is right in the next.
fn next_read_chunk() -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static READS: AtomicUsize = AtomicUsize::new(0);
    // 1237 is coprime to the 3072 sizes, so the sizes cycle through all of them.
    1024 + READS.fetch_add(1, Ordering::Relaxed).wrapping_mul(1237) % 3072
}

/// The whole of `/proc/locks`, read with `chunk`-byte `read(2)` calls.
#[allow(
    clippy::disallowed_methods,
    reason = "a fixed /proc path, never a caller path (§6.4)"
)]
fn read_proc_locks(chunk: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let fd = rustix::fs::open(
        "/proc/locks",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .ok()?;
    let mut file = std::fs::File::from(fd);
    let mut out = Vec::new();
    let mut buf = vec![0u8; chunk];
    loop {
        match file.read(&mut buf) {
            Ok(0) => return Some(out),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
}

/// One read of `/proc/locks`: the rows on `files`, sorted.
fn rows_on(files: &BTreeMap<(u32, u32, u64), LockTarget>) -> Result<Vec<ProcLock>, HelperError> {
    let text = read_proc_locks(next_read_chunk()).ok_or_else(|| {
        HelperError::new(
            crate::proto::error::ErrorKind::Io,
            "cannot read /proc/locks",
        )
        .with("syscall", "read")
    })?;
    let mut rows: Vec<ProcLock> = parse_proc_locks(&String::from_utf8_lossy(&text))
        .into_iter()
        .filter(|l| files.contains_key(&(l.major, l.minor, l.ino)))
        .collect();
    rows.sort();
    Ok(rows)
}

/// The rows on `files`, once [`AGREEING_PROC_LOCKS_READS`] consecutive reads
/// of `/proc/locks` agree.
///
/// `/proc/locks` is a seq_file: one `read(2)` returns at most a page, and
/// the next resumes at a row *index*. A lock taken or released anywhere on
/// the system between two of those reads shifts the rows, so one read of the
/// whole file can show a row twice or skip a held lock. Only rows on our own
/// files are compared, so churn elsewhere does not prevent agreement.
///
/// # Errors
///
/// `io` when the file cannot be read, or when no such run of agreeing reads
/// occurs within [`MAX_PROC_LOCKS_READS`] (`data.reason = "proc_locks_unsettled"`).
fn settled_rows(
    files: &BTreeMap<(u32, u32, u64), LockTarget>,
) -> Result<Vec<ProcLock>, HelperError> {
    settle(|| rows_on(files))
}

/// The core of [`settled_rows`]: call `read` until
/// [`AGREEING_PROC_LOCKS_READS`] consecutive results agree, at most
/// [`MAX_PROC_LOCKS_READS`] times.
fn settle(
    mut read: impl FnMut() -> Result<Vec<ProcLock>, HelperError>,
) -> Result<Vec<ProcLock>, HelperError> {
    let mut prev = read()?;
    let mut agreeing = 1;
    for _ in 1..MAX_PROC_LOCKS_READS {
        let next = read()?;
        if next == prev {
            agreeing += 1;
            if agreeing == AGREEING_PROC_LOCKS_READS {
                return Ok(next);
            }
        } else {
            agreeing = 1;
            prev = next;
        }
    }
    Err(HelperError::new(
        crate::proto::error::ErrorKind::Io,
        "/proc/locks did not give agreeing reads",
    )
    .with("syscall", "read")
    .with("reason", "proc_locks_unsettled"))
}

/// Join `held` rows to their lock files and holder records, and put them in
/// the order `lock.status` reports: key order, then pid, then mode. Rows of
/// one file can differ only in pid and mode, so the sort key is total and the
/// result does not depend on the order of `held`.
fn order_holders(
    held: Vec<ProcLock>,
    files: &BTreeMap<(u32, u32, u64), LockTarget>,
    records: &BTreeMap<u32, HolderRecord>,
) -> Vec<LockHolder> {
    let mut out: Vec<(LockTarget, LockHolder)> = held
        .into_iter()
        .filter_map(|l| {
            let target = files.get(&(l.major, l.minor, l.ino))?.clone();
            let rec = records.get(&l.pid);
            Some((
                target.clone(),
                LockHolder {
                    key: target.to_ref(),
                    mode: l.mode,
                    pid: l.pid,
                    peer_uid: rec.map(|r| r.peer_uid),
                    holder: rec.and_then(|r| r.holder.clone()),
                    since: rec.map(|r| r.since.clone()),
                },
            ))
        })
        .collect();
    out.sort_by(|(a, x), (b, y)| a.cmp(b).then(x.pid.cmp(&y.pid)).then(x.mode.cmp(&y.mode)));
    out.into_iter().map(|(_, h)| h).collect()
}

/// Every held lock on a lock file under `dirs.locks`, optionally only for
/// `filter`'s targets, in key order, then pid, then mode. Stale holder
/// records are deleted on the way (§9.5 step 4).
///
/// # Errors
///
/// `io` when `/proc/locks` or a lock directory cannot be read.
pub fn lock_status(
    dirs: &LockDirs,
    filter: Option<&BTreeSet<LockTarget>>,
) -> Result<Vec<LockHolder>, HelperError> {
    // Lock files by (dev, inode).
    let dir = open_locks_dir(&dirs.locks)?;
    let mut files: BTreeMap<(u32, u32, u64), LockTarget> = BTreeMap::new();
    match filter {
        Some(targets) => {
            for t in targets {
                if let Some(id) = dev_ino(&dir, &file_name(t)) {
                    files.insert(id, t.clone());
                }
            }
        }
        None => {
            let mut listing =
                rustix::fs::Dir::read_from(&dir).map_err(|e| io_error("getdents64", "locks", e))?;
            while let Some(ent) = listing.read() {
                let ent = ent.map_err(|e| io_error("getdents64", "locks", e))?;
                let Ok(name) = ent.file_name().to_str() else {
                    continue;
                };
                let target = match parse_file_name(name) {
                    Some(ParsedName::Plain(t)) => t,
                    Some(ParsedName::Hashed { kind, sha256 }) => {
                        match read_hashed_name(&dir, name, kind, &sha256) {
                            Some(t) => t,
                            None => continue,
                        }
                    }
                    None => continue,
                };
                if let Some(id) = dev_ino(&dir, name) {
                    files.insert(id, target);
                }
            }
        }
    }

    let held = settled_rows(&files)?;
    let records = live_records(dirs)?;
    Ok(order_holders(held, &files, &records))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::ops::{Holder, HolderTool, LockKind};

    fn target(kind: LockKind, name: &str) -> LockTarget {
        LockTarget::parse(kind, name, "key").unwrap()
    }

    fn row(mode: LockMode, pid: u32, ino: u64) -> ProcLock {
        ProcLock {
            mode,
            pid,
            major: 0,
            minor: 0x1a,
            ino,
        }
    }

    /// Every permutation of `items` (Heap's algorithm).
    fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
        fn go<T: Clone>(k: usize, a: &mut Vec<T>, out: &mut Vec<Vec<T>>) {
            if k <= 1 {
                out.push(a.clone());
                return;
            }
            for i in 0..k {
                go(k - 1, a, out);
                let j = if k.is_multiple_of(2) { i } else { 0 };
                a.swap(j, k - 1);
            }
        }
        let mut out = Vec::new();
        go(items.len(), &mut items.to_vec(), &mut out);
        out
    }

    #[test]
    fn order_holders_is_key_then_pid_then_mode_for_any_input_order() {
        let web = target(LockKind::Project, "web");
        let tank = target(LockKind::Dataset, "tank");
        let long = target(LockKind::Dataset, &format!("tank/{}", "n".repeat(150)));
        let files: BTreeMap<(u32, u32, u64), LockTarget> = [
            ((0, 0x1a, 1), web.clone()),
            ((0, 0x1a, 2), tank.clone()),
            ((0, 0x1a, 3), long.clone()),
        ]
        .into_iter()
        .collect();
        let session = Holder {
            tool: HolderTool::Mcp,
            op: "test.session".into(),
            reason: None,
        };
        let records: BTreeMap<u32, HolderRecord> = [(
            100,
            HolderRecord {
                pid: 100,
                starttime: 5,
                peer_uid: 77,
                holder: Some(session.clone()),
                since: "2026-10-06T12:00:00Z".into(),
                keys: Vec::new(),
            },
        )]
        .into_iter()
        .collect();
        // The integration test's four rows, plus a pid below the others on
        // `tank`, and `tank` held in both modes by one pid.
        let rows = vec![
            row(LockMode::Ex, 100, 1),
            row(LockMode::Sh, 100, 2),
            row(LockMode::Sh, 100, 2),
            row(LockMode::Ex, 100, 3),
            row(LockMode::Sh, 7, 2),
            row(LockMode::Ex, 100, 2),
        ];
        let holder = |t: &LockTarget, mode, pid, known: bool| LockHolder {
            key: t.to_ref(),
            mode,
            pid,
            peer_uid: known.then_some(77),
            holder: known.then(|| session.clone()),
            since: known.then(|| "2026-10-06T12:00:00Z".to_string()),
        };
        let want = vec![
            holder(&web, LockMode::Ex, 100, true),
            holder(&tank, LockMode::Sh, 7, false),
            holder(&tank, LockMode::Ex, 100, true),
            holder(&tank, LockMode::Sh, 100, true),
            holder(&tank, LockMode::Sh, 100, true),
            holder(&long, LockMode::Ex, 100, true),
        ];
        let perms = permutations(&rows);
        assert_eq!(perms.len(), 720);
        for p in perms {
            assert_eq!(order_holders(p.clone(), &files, &records), want, "{p:?}");
        }
        // A row on a file outside `files` is dropped.
        let mut with_stray = rows;
        with_stray.push(row(LockMode::Ex, 1, 99));
        assert_eq!(order_holders(with_stray, &files, &records), want);
    }

    #[test]
    fn settle_ignores_a_glitched_read_followed_by_agreeing_reads() {
        let full = vec![row(LockMode::Ex, 1, 1), row(LockMode::Sh, 2, 2)];
        let dropped = vec![row(LockMode::Ex, 1, 1)];
        let repeated = vec![
            row(LockMode::Ex, 1, 1),
            row(LockMode::Sh, 2, 2),
            row(LockMode::Sh, 2, 2),
        ];
        // A seq_file read that dropped a row, then one that repeated a row
        // and one that dropped it again (agreeing pairs of wrong reads do
        // not settle), then the full set until it settles.
        let mut script = vec![dropped.clone(), full.clone(), full.clone()];
        script.extend([repeated.clone(), repeated, dropped.clone(), dropped]);
        let tail = vec![full.clone(); AGREEING_PROC_LOCKS_READS];
        let total = script.len() + tail.len();
        script.extend(tail);
        let mut script = script.into_iter();
        let mut reads = 0;
        let got = settle(|| {
            reads += 1;
            Ok(script.next().expect("read after the script ended"))
        })
        .unwrap();
        assert_eq!(got, full);
        assert_eq!(reads, total);
    }

    #[test]
    fn settle_gives_up_after_the_read_budget() {
        let mut reads = 0usize;
        let e = settle(|| {
            reads += 1;
            // Never the same twice in a row.
            Ok(vec![row(LockMode::Ex, 1, reads as u64)])
        })
        .unwrap_err();
        assert_eq!(reads, MAX_PROC_LOCKS_READS);
        assert_eq!(e.kind, crate::proto::error::ErrorKind::Io);
        assert_eq!(e.data["reason"], "proc_locks_unsettled");
    }

    #[test]
    fn settle_passes_a_read_error_through() {
        let mut reads = 0;
        let e = settle(|| {
            reads += 1;
            if reads == 1 {
                Ok(Vec::new())
            } else {
                Err(HelperError::internal("boom"))
            }
        })
        .unwrap_err();
        assert_eq!(reads, 2);
        assert_eq!(e.kind, crate::proto::error::ErrorKind::Internal);
    }

    #[test]
    fn parses_flock_lines_only() {
        let text = "\
1: FLOCK  ADVISORY  WRITE 1234 00:1a:5678 0 EOF
2: FLOCK  ADVISORY  READ  99 fd:01:42 0 EOF
3: POSIX  ADVISORY  WRITE 7 00:1a:5678 0 EOF
4: -> FLOCK  ADVISORY  WRITE 8 00:1a:5678 0 EOF
  4: -> FLOCK  ADVISORY  READ 9 00:1a:5678 0 EOF
7: LEASE  ACTIVE    READ  11 00:1a:5678 0 EOF
8: DELEG  ACTIVE    WRITE 12 00:1a:5678 0 EOF
9: LEASE  BREAKING  UNLCK 13 00:1a:5678 0 EOF
5: OFDLCK ADVISORY  READ  -1 00:1a:9 0 EOF
6: FLOCK  ADVISORY  WRITE 1 103:2:7 0 EOF
garbage
";
        let got = parse_proc_locks(text);
        assert_eq!(
            got,
            vec![
                ProcLock {
                    mode: LockMode::Ex,
                    pid: 1234,
                    major: 0,
                    minor: 0x1a,
                    ino: 5678
                },
                ProcLock {
                    mode: LockMode::Sh,
                    pid: 99,
                    major: 0xfd,
                    minor: 1,
                    ino: 42
                },
                ProcLock {
                    mode: LockMode::Ex,
                    pid: 1,
                    major: 0x103,
                    minor: 2,
                    ino: 7
                },
            ]
        );
    }
}
