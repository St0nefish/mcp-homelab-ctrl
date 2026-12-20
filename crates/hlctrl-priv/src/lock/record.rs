//! Holder records (§9.1): `<holders>/<pid>-<starttime>.json`, one per helper
//! process that holds any lock, rewritten whenever its held set changes and
//! removed when it holds nothing.
//!
//! A record is written to `.<pid>-<starttime>.json.tmp` (created `O_EXCL |
//! O_NOFOLLOW`) and renamed into place, so a reader sees the old record or
//! the new one, never a torn one. Only this process ever writes its own
//! name: `(pid, starttime)` is unique for the life of the boot.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{AtFlags, Mode, OFlags};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use super::file::{LockDirs, io_error, open_dir};
use super::key::{KeySet, LockTarget};
use crate::proto::error::HelperError;
use crate::proto::ops::{Holder, LockMode, LockRef};

/// One key in a holder record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordKey {
    pub key: LockRef,
    pub mode: LockMode,
}

/// A holder record's content (§9.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolderRecord {
    pub pid: u32,
    pub starttime: u64,
    pub peer_uid: u32,
    /// The session's holder; absent for a process holding only an op's own
    /// keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<Holder>,
    pub since: String,
    pub keys: Vec<RecordKey>,
}

/// `<pid>-<starttime>.json`.
pub(crate) fn record_name(pid: u32, starttime: u64) -> String {
    format!("{pid}-{starttime}.json")
}

/// The `(pid, starttime)` a record or its temp file is named for.
pub(crate) fn parse_record_name(name: &str) -> Option<(u32, u64, bool)> {
    let (stem, tmp) = match name.strip_prefix('.') {
        Some(t) => (t.strip_suffix(".json.tmp")?, true),
        None => (name.strip_suffix(".json")?, false),
    };
    let (pid, st) = stem.split_once('-')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(pid) || !digits(st) {
        return None;
    }
    Some((pid.parse().ok()?, st.parse().ok()?, tmp))
}

/// Read a whole small file under `/proc` (§6.4: fixed paths only).
#[allow(
    clippy::disallowed_methods,
    reason = "a fixed /proc path, never a caller path (§6.4)"
)]
pub(crate) fn read_proc(path: &str) -> Option<Vec<u8>> {
    let fd = rustix::fs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).ok()?;
    let mut buf = Vec::new();
    std::fs::File::from(fd).read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// Field 22 of `/proc/<pid>/stat`: the start time in clock ticks since
/// boot. `comm` (field 2) may contain spaces and `)`, so fields are counted
/// after the **last** `)`.
pub(crate) fn parse_starttime(stat: &[u8]) -> Option<u64> {
    let close = stat.iter().rposition(|&b| b == b')')?;
    let rest = std::str::from_utf8(&stat[close + 1..]).ok()?;
    // After `)`: field 3 (state) is index 0, so field 22 is index 19.
    rest.split_ascii_whitespace().nth(19)?.parse().ok()
}

/// What `/proc/<pid>/stat` says about a pid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProcState {
    /// `ENOENT` or `ESRCH`: no such process.
    Gone,
    /// Running, with this start time.
    Started(u64),
    /// Any other failure to read or parse: nothing is concluded.
    Unknown,
}

#[allow(
    clippy::disallowed_methods,
    reason = "a fixed /proc path built from a pid, never a caller path (§6.4)"
)]
pub(crate) fn proc_state(pid: u32) -> ProcState {
    let gone = |e: Errno| matches!(e, Errno::NOENT | Errno::SRCH);
    let fd = match rustix::fs::open(
        format!("/proc/{pid}/stat").as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(e) if gone(e) => return ProcState::Gone,
        Err(_) => return ProcState::Unknown,
    };
    let mut buf = Vec::new();
    if let Err(e) = std::fs::File::from(fd).read_to_end(&mut buf) {
        return match Errno::from_io_error(&e) {
            Some(e) if gone(e) => ProcState::Gone,
            _ => ProcState::Unknown,
        };
    }
    parse_starttime(&buf).map_or(ProcState::Unknown, ProcState::Started)
}

/// How many times [`settled_state`] probes a pid that reads as
/// [`ProcState::Unknown`] before giving up on it.
const PROC_STATE_ATTEMPTS: usize = 4;

/// The wait between those probes.
const PROC_STATE_PAUSE: std::time::Duration = std::time::Duration::from_millis(2);

/// `probe(pid)`, repeated while it says [`ProcState::Unknown`] (a transient
/// read failure such as `EMFILE` under load), at most [`PROC_STATE_ATTEMPTS`]
/// times with `pause` between them. [`ProcState::Gone`] and
/// [`ProcState::Started`] are conclusions and are returned at once; after the
/// last attempt an `Unknown` stays `Unknown`, which never deletes a record.
pub(crate) fn settled_state(
    pid: u32,
    mut probe: impl FnMut(u32) -> ProcState,
    mut pause: impl FnMut(),
) -> ProcState {
    let mut state = probe(pid);
    for _ in 1..PROC_STATE_ATTEMPTS {
        if state != ProcState::Unknown {
            break;
        }
        pause();
        state = probe(pid);
    }
    state
}

/// This process's `(pid, starttime)`. A process's start time never changes,
/// so the first successful read is kept (and used again only for the same
/// pid), which lets a later `/proc` read failure under load still identify it.
pub(crate) fn self_identity() -> Result<(u32, u64), HelperError> {
    static KNOWN: std::sync::OnceLock<(u32, u64)> = std::sync::OnceLock::new();
    let pid = rustix::process::getpid()
        .as_raw_nonzero()
        .get()
        .unsigned_abs();
    if let Some(&(p, st)) = KNOWN.get()
        && p == pid
    {
        return Ok((p, st));
    }
    let st = read_proc("/proc/self/stat")
        .as_deref()
        .and_then(parse_starttime)
        .ok_or_else(|| HelperError::internal("cannot read this process's start time"))?;
    let _ = KNOWN.set((pid, st));
    Ok((pid, st))
}

/// UTC now, RFC 3339 to the second: `2026-10-06T12:00:00Z`.
pub(crate) fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    rfc3339(secs)
}

pub(crate) fn rfc3339(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days, for days since 1970-01-01 (>= 0).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

/// One key this process holds. The fd is shared by every scope using the
/// key; the flock is released when the last of them drops it.
#[derive(Debug)]
struct Slot {
    mode: LockMode,
    fd: Weak<OwnedFd>,
    since: String,
    peer_uid: u32,
}

/// A key newly taken, for [`Registry::add`].
pub(crate) struct Taken {
    pub target: LockTarget,
    pub mode: LockMode,
    pub fd: Arc<OwnedFd>,
}

/// Everything this process holds, and the record that mirrors it.
///
/// This is the process-wide held set of §9.4: every acquisition is checked
/// against it, so overlapping scopes in one process reuse one open file
/// description per key and never self-conflict.
#[derive(Debug, Default)]
pub(crate) struct Registry {
    next: u64,
    held: BTreeMap<LockTarget, Slot>,
    /// The holders of open sessions, by registration id.
    holders: BTreeMap<u64, Holder>,
    identity: Option<(u32, u64)>,
}

impl Registry {
    /// Forget keys whose last fd is gone. Returns whether any were.
    fn prune(&mut self) -> bool {
        let before = self.held.len();
        self.held.retain(|_, s| s.fd.strong_count() > 0);
        self.held.len() != before
    }

    /// Every live key and its mode.
    pub fn held_set(&mut self) -> KeySet {
        self.prune();
        let mut set = KeySet::new();
        for (t, s) in &self.held {
            set.insert(t.clone(), s.mode);
        }
        set
    }

    /// Every live key with its mode and the fd carrying it, taken in one
    /// step. A scope releases its fds without this registry (so a flock is
    /// never kept waiting on it), so a key can lose its last fd at any moment:
    /// a held set read first and the fds fetched after would disagree about
    /// such a key. Here a key is live exactly when its fd was upgraded, and
    /// the returned strong references keep it live until they are dropped.
    pub fn live(&mut self) -> (KeySet, BTreeMap<LockTarget, Arc<OwnedFd>>) {
        let mut set = KeySet::new();
        let mut fds = BTreeMap::new();
        for (t, s) in &self.held {
            if let Some(fd) = s.fd.upgrade() {
                set.insert(t.clone(), s.mode);
                fds.insert(t.clone(), fd);
            }
        }
        self.prune();
        (set, fds)
    }

    /// Record newly taken keys (and a session's holder) and rewrite the
    /// record. Returns the id to pass to [`remove`](Self::remove).
    pub fn add(
        &mut self,
        dirs: &LockDirs,
        peer_uid: u32,
        holder: Option<Holder>,
        since: &str,
        taken: &[Taken],
    ) -> Result<u64, HelperError> {
        let id = self.next;
        self.next += 1;
        for t in taken {
            self.held.insert(
                t.target.clone(),
                Slot {
                    mode: t.mode,
                    fd: Arc::downgrade(&t.fd),
                    since: since.to_string(),
                    peer_uid,
                },
            );
        }
        if let Some(h) = holder {
            self.holders.insert(id, h);
        }
        if let Err(e) = self.sync(dirs) {
            self.holders.remove(&id);
            for t in taken {
                self.held.remove(&t.target);
            }
            return Err(e);
        }
        Ok(id)
    }

    /// After a scope dropped its fds: forget what it alone held, and its
    /// holder, and rewrite (or remove) the record when anything changed. A
    /// failure is logged, since nobody is left to tell.
    pub fn remove(&mut self, dirs: &LockDirs, id: Option<u64>) {
        let had_holder = id.is_some_and(|id| self.holders.remove(&id).is_some());
        if !(self.prune() || had_holder) {
            return;
        }
        if let Err(e) = self.sync(dirs) {
            let _ = writeln!(
                std::io::stderr().lock(),
                "hlctrl-priv: cannot update the holder record: {e}"
            );
        }
    }

    fn identity(&mut self) -> Result<(u32, u64), HelperError> {
        if let Some(i) = self.identity {
            return Ok(i);
        }
        let i = self_identity()?;
        self.identity = Some(i);
        Ok(i)
    }

    /// The record for the live held set: the session's holder (if any), and
    /// the peer and `since` of the earliest acquisition.
    fn record(&self, pid: u32, starttime: u64) -> Option<HolderRecord> {
        let earliest = self.held.values().min_by(|a, b| a.since.cmp(&b.since))?;
        Some(HolderRecord {
            pid,
            starttime,
            peer_uid: earliest.peer_uid,
            holder: self.holders.values().next().cloned(),
            since: earliest.since.clone(),
            keys: self
                .held
                .iter()
                .map(|(t, s)| RecordKey {
                    key: t.to_ref(),
                    mode: s.mode,
                })
                .collect(),
        })
    }

    fn sync(&mut self, dirs: &LockDirs) -> Result<(), HelperError> {
        let (pid, st) = self.identity()?;
        let dir = open_dir(&dirs.holders)?;
        let name = record_name(pid, st);
        match self.record(pid, st) {
            None => match rustix::fs::unlinkat(&dir, name.as_str(), AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => Ok(()),
                Err(e) => Err(io_error("unlinkat", &name, e)),
            },
            Some(rec) => write_record(&dir, &name, &rec),
        }
    }
}

fn write_record(dir: &OwnedFd, name: &str, rec: &HolderRecord) -> Result<(), HelperError> {
    let tmp = format!(".{name}.tmp");
    let body = serde_json::to_vec(rec)
        .map_err(|e| HelperError::internal(format!("holder record does not serialize: {e}")))?;
    match rustix::fs::unlinkat(dir, tmp.as_str(), AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => return Err(io_error("unlinkat", &tmp, e)),
    }
    let fd = rustix::fs::openat(
        dir,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| io_error("openat", &tmp, e))?;
    let mut f = std::fs::File::from(fd);
    f.write_all(&body)
        .map_err(|e| io_error("write", &tmp, Errno::from_io_error(&e).unwrap_or(Errno::IO)))?;
    drop(f);
    rustix::fs::renameat(dir, tmp.as_str(), dir, name).map_err(|e| io_error("renameat", name, e))
}

/// Every live holder record under `dirs.holders`, by pid. A record (or temp
/// file) whose pid is gone, or whose pid now has another start time, is
/// deleted (§9.5 step 4). An unreadable record of a live process is skipped,
/// never deleted; a pid whose `/proc` entry cannot be read is probed again a
/// few times first ([`settled_state`]), and this process's own record is
/// joined even if it stays unreadable.
pub(crate) fn live_records(dirs: &LockDirs) -> Result<BTreeMap<u32, HolderRecord>, HelperError> {
    let dir = open_dir(&dirs.holders)?;
    let mut names = Vec::new();
    let mut listing =
        rustix::fs::Dir::read_from(&dir).map_err(|e| io_error("getdents64", "holders", e))?;
    while let Some(ent) = listing.read() {
        let ent = ent.map_err(|e| io_error("getdents64", "holders", e))?;
        if let Ok(n) = ent.file_name().to_str() {
            names.push(n.to_string());
        }
    }
    let own_pid = std::process::id();
    let mut live = BTreeMap::new();
    for n in names {
        let Some((pid, st, tmp)) = parse_record_name(&n) else {
            continue;
        };
        let state = settled_state(pid, proc_state, || {
            std::thread::sleep(PROC_STATE_PAUSE);
        });
        match state {
            ProcState::Started(now) if now == st => {}
            // Gone, or a reused pid: the record describes nobody.
            ProcState::Gone | ProcState::Started(_) => {
                let _ = rustix::fs::unlinkat(&dir, n.as_str(), AtFlags::empty());
                continue;
            }
            // This process is running, whatever its `/proc` entry says, so a
            // record that names it with this process's own start time is
            // joined; a record naming another start time stays unvouched for.
            ProcState::Unknown if pid == own_pid && self_identity().is_ok_and(|(_, s)| s == st) => {
            }
            // Nothing is concluded: keep the record, but do not vouch for it.
            ProcState::Unknown => continue,
        }
        if tmp {
            continue;
        }
        let Ok(fd) = rustix::fs::openat(
            &dir,
            n.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            continue;
        };
        let mut buf = Vec::new();
        if std::fs::File::from(fd)
            .take(1 << 20)
            .read_to_end(&mut buf)
            .is_err()
        {
            continue;
        }
        if let Ok(rec) = serde_json::from_slice::<HolderRecord>(&buf)
            && rec.pid == pid
            && rec.starttime == st
        {
            live.insert(pid, rec);
        }
    }
    Ok(live)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starttime_skips_a_hostile_comm() {
        let stat = b"42 (a) b) c) S 1 42 42 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 10";
        assert_eq!(parse_starttime(stat), Some(987_654));
        assert_eq!(parse_starttime(b"42 (x) S 1"), None);
        assert!(matches!(
            proc_state(std::process::id()),
            ProcState::Started(_)
        ));
        // pid_max is at most 2^22.
        assert_eq!(proc_state(4_999_999), ProcState::Gone);
    }

    proptest::proptest! {
        /// `comm` may hold anything but NUL — spaces, `(`, `)`, digits —
        /// and the start time is still field 22.
        #[test]
        fn starttime_survives_any_comm(
            comm in "[^\\x00]{0,32}",
            pid in 1u32..4_194_304,
            start in proptest::num::u64::ANY,
            fields in proptest::collection::vec(0u64..1_000_000, 18),
        ) {
            let middle: Vec<String> = fields.iter().map(u64::to_string).collect();
            let stat = format!("{pid} ({comm}) S {} {start} 4096 10 18446744073709551615\n",
                middle.join(" "));
            proptest::prop_assert_eq!(parse_starttime(stat.as_bytes()), Some(start));
        }
    }

    #[test]
    fn settled_state_retries_only_unknown() {
        let run = |script: &[ProcState]| {
            let mut it = script.iter().copied();
            let (mut probes, mut pauses) = (0, 0);
            let got = settled_state(
                7,
                |pid| {
                    assert_eq!(pid, 7);
                    probes += 1;
                    it.next().expect("probed past the script")
                },
                || pauses += 1,
            );
            (got, probes, pauses)
        };
        use ProcState::{Gone, Started, Unknown};
        // A transient failure, then an answer.
        assert_eq!(run(&[Unknown, Unknown, Started(9)]), (Started(9), 3, 2));
        assert_eq!(run(&[Unknown, Gone]), (Gone, 2, 1));
        // An answer is final at once.
        assert_eq!(run(&[Started(1)]), (Started(1), 1, 0));
        assert_eq!(run(&[Gone]), (Gone, 1, 0));
        // Never an answer: bounded, and still Unknown (so never deleted).
        assert_eq!(
            run(&[Unknown; PROC_STATE_ATTEMPTS]),
            (Unknown, PROC_STATE_ATTEMPTS, PROC_STATE_ATTEMPTS - 1)
        );
    }

    #[test]
    fn record_names() {
        assert_eq!(record_name(12, 345), "12-345.json");
        assert_eq!(parse_record_name("12-345.json"), Some((12, 345, false)));
        assert_eq!(parse_record_name(".12-345.json.tmp"), Some((12, 345, true)));
        for bad in [
            "12-.json",
            "-1-2.json",
            "a-1.json",
            "12-345.json.bak",
            "12_345.json",
        ] {
            assert_eq!(parse_record_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn rfc3339_formats_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_791_244_800 + 3_723), "2026-10-06T01:02:03Z");
    }
}
