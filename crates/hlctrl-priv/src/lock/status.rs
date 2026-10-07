//! `lock.status` (§9.5): who holds what, from `/proc/locks`. Read-only; it
//! never takes a lock.

use std::collections::{BTreeMap, BTreeSet};

use super::file::{
    LockDirs, ParsedName, dev_ino, file_name, io_error, open_locks_dir, parse_file_name,
    read_hashed_name,
};
use super::key::LockTarget;
use super::record::{live_records, read_proc};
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

/// The most reads of `/proc/locks` spent looking for two that agree.
const MAX_PROC_LOCKS_READS: usize = 32;

/// One read of `/proc/locks`: the rows on `files`, sorted.
fn rows_on(files: &BTreeMap<(u32, u32, u64), LockTarget>) -> Result<Vec<ProcLock>, HelperError> {
    let text = read_proc("/proc/locks").ok_or_else(|| {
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

/// The rows on `files`, from two consecutive reads of `/proc/locks` that
/// agree.
///
/// `/proc/locks` is a seq_file: one `read(2)` returns at most a page, and
/// the next resumes at a row *index*. A lock taken or released anywhere on
/// the system between two of those reads shifts the rows, so one read of the
/// whole file can show a row twice or skip a held lock. Only rows on our own
/// files are compared, so churn elsewhere does not prevent agreement.
///
/// # Errors
///
/// `io` when the file cannot be read, or when no two consecutive reads agree
/// within [`MAX_PROC_LOCKS_READS`] (`data.reason = "proc_locks_unsettled"`).
fn settled_rows(
    files: &BTreeMap<(u32, u32, u64), LockTarget>,
) -> Result<Vec<ProcLock>, HelperError> {
    let mut prev = rows_on(files)?;
    for _ in 1..MAX_PROC_LOCKS_READS {
        let next = rows_on(files)?;
        if next == prev {
            return Ok(next);
        }
        prev = next;
    }
    Err(HelperError::new(
        crate::proto::error::ErrorKind::Io,
        "/proc/locks did not give two agreeing reads",
    )
    .with("syscall", "read")
    .with("reason", "proc_locks_unsettled"))
}

/// Every held lock on a lock file under `dirs.locks`, optionally only for
/// `filter`'s targets, in key order then pid. Stale holder records are
/// deleted on the way (§9.5 step 4).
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
    out.sort_by(|(a, x), (b, y)| a.cmp(b).then(x.pid.cmp(&y.pid)));
    Ok(out.into_iter().map(|(_, h)| h).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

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
