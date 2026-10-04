//! NFSv4 server state: which clients hold opens, locks or delegations on a
//! dataset, read from `/proc/fs/nfsd/clients/<id>/{info,states}`.
//!
//! A client holding NFSv4 state (a read delegation is the common case) on a
//! file inside a dataset keeps that dataset's superblock busy: `zfs unmount`
//! fails, and `zfs destroy -r` fails part-way through, after it has already
//! destroyed snapshots. The dataset-destroy preflight therefore lists every
//! client holding state on the dataset's device, together with everything
//! *else* that client holds, because the remedy of last resort — writing
//! `expire` to the client's `ctl` file — drops all of the client's state on
//! this server, not just the part on this dataset.
//!
//! The narrower remedy is [`NFSD_UNLOCK_FILESYSTEM`]: a mount point written to
//! it releases the state nfsd holds on that one filesystem, every client's,
//! and nothing else. Not every node's nfsd is assumed to offer the file, and
//! the destroy treats its absence as "not available here", not as a failure.
//! On charlie (Ubuntu 24.04, kernel 7.0.0-34-generic, NFSv4.2 client) the write
//! released a read delegation only after the dataset had been unshared; while
//! it was still exported the write alone did not. Whether another kernel's
//! `unlock_filesystem` releases NFSv4 state or only NLM locks is not checked
//! here; the destroy re-scans the client table afterwards and only that
//! decides.
//!
//! # Reading
//!
//! `/proc/fs/nfsd/clients` is readable only by root, and the remote shell
//! expands a glob as the unprivileged SSH user, so the client directories
//! cannot be named by a glob. One `sudo grep -r -a -H -e '' --include=info
//! --include=states -- /proc/fs/nfsd/clients` ([`crate::privileges::GREP`])
//! reads every client's `info` and `states` in one command, `grep` itself
//! walking the directory as root; each output row is prefixed with the file
//! it came from, which is how rows are attributed to a client. Client ids come
//! from that walk, never from a caller.
//!
//! A client can expire between `grep` listing its directory and opening a file
//! in it; `grep` then exits 2 naming a path *under* the client table. That is a
//! partial reading, not an answer: [`scan`] reads again (up to
//! [`SCAN_ATTEMPTS`] times) and reports an error if the table will not hold
//! still. Only a complaint about the table itself — `/proc/fs/nfsd/clients`
//! does not exist — means nfsd is not running.
//!
//! # The `states` row grammar
//!
//! Each state is one row, printed by the kernel's `nfs4_show_{open,lock,deleg,
//! layout}`. Rows of these shapes were captured from charlie (Ubuntu 24.04,
//! kernel 7.0.0-34-generic, NFSv4.2 client):
//!
//! ```text
//! - 0x00000001e013b96a71f21bdd8e150400: { type: deleg, access: r, superblock: "00:2c:34", filename: "/" }
//! - 0x00000001e013b96a71f21bdd912d0400: { type: deleg, access: r, superblock: "00:7a:3700", filename: "shadercache/8870" }
//! - 0x00000001e013b96a71f21bdd908d0000: { type: deleg, access: r, admin-revoked }
//! - 0x00000001e013b96a71f21bdd74390400: { type: deleg, access: ra }
//! - 0x…: { type: open, access: r-, deny: --, superblock: "00:5c:149", filename: "data/triage.db", owner: "open id:\x00…" }
//! ```
//!
//! A `filename` may be a relative component, the superblock minor may be
//! three hex digits (`14b`), and a row may carry no superblock at all.
//!
//! Everything up to and including `superblock` is kernel-generated bare words.
//! The free text — `filename`, `owner`, and bare flags such as `admin-revoked`
//! — only ever follows it, and is not guaranteed free of `"` or `, `. The
//! parser reads the head and the superblock strictly and treats the rest as
//! report text, so a file name containing `"`, `, ` or a second `superblock: "`
//! cannot change which device a state is attributed to: the first
//! `superblock: "` wins. The head ends at the first `filename: "` or
//! `owner: "`; a `superblock` after that is free text (an NFS client chooses
//! its own `owner`), neither a device nor an error. A row whose head mentions
//! `superblock` and does not fit this grammar is a [`FsError::Parse`], never
//! skipped — a skipped row is a
//! delegation the preflight would not report, and the destroy would then fail
//! after destroying snapshots. A row that does not mention a superblock cannot
//! be attributed to a dataset either way, and is kept without a device.
//!
//! The `layout` row shape and the `lock` shape are taken from the kernel
//! source; no `layout` or `lock` row has been captured.
//!
//! `superblock:` renders the device as **hex** `major:minor` followed by the
//! inode number (`"%02x:%02x:%ld"` in the kernel); mountinfo renders the same
//! device in **decimal** (`0:217`). [`parse_superblock`] decodes the former
//! into the [`DevId`] the latter is parsed into.
//!
//! # Lines
//!
//! Every byte passes through `str::lines()` exactly once ([`crate::line`]):
//! [`parse_clients_dump`] splits the grep output into rows and hands each row
//! to the row parsers as it is, rather than re-joining rows into text that the
//! text-level entry points would split a second time.

use std::collections::BTreeMap;
use std::fmt;

use serde::Serialize;

use crate::error::SshError;
use crate::frag;
use crate::fs::error::FsError;
use crate::fs::mountinfo::{DevId, encode_octal_escapes};
use crate::fs::zfs::ZfsManager;
use crate::privileges::{GREP, TEE};
use crate::remote_cmd::RemoteCmd;

/// Where nfsd publishes its per-client directories.
pub const NFSD_CLIENTS_DIR: &str = "/proc/fs/nfsd/clients";

/// The nfsd file a mount point is written to, to release the state nfsd holds
/// on that filesystem. Not every node's nfsd offers it.
pub const NFSD_UNLOCK_FILESYSTEM: &str = "/proc/fs/nfsd/unlock_filesystem";

/// How many times [`scan`] reads the client table when a client expires under
/// the walk, before it reports an error instead.
pub const SCAN_ATTEMPTS: usize = 3;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// An nfsd client id — the numeric directory name under
/// [`NFSD_CLIENTS_DIR`]. Only digits are representable, so the `ctl` path
/// built from it cannot leave that directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct NfsClientId(u64);

impl NfsClientId {
    /// Parse a client directory name.
    ///
    /// # Errors
    /// [`FsError::Parse`] unless `s` is a non-empty run of ASCII digits.
    pub fn parse(s: &str) -> Result<Self, FsError> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(FsError::Parse(format!("invalid nfsd client id {s:?}")));
        }
        s.parse::<u64>()
            .map(Self)
            .map_err(|e| FsError::Parse(format!("invalid nfsd client id {s:?}: {e}")))
    }
}

impl From<u64> for NfsClientId {
    fn from(v: u64) -> Self {
        Self(v)
    }
}

impl fmt::Display for NfsClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// One row of a client's `states` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NfsState {
    /// The `0x…` stateid the row starts with.
    pub stateid: String,
    /// `type:` — `open`, `lock`, `deleg`, `layout`, ….
    pub kind: Option<String>,
    /// `access:` — e.g. `r`, `rw`.
    pub access: Option<String>,
    /// `superblock:` as printed (hex `maj:min:inode`).
    pub superblock: Option<String>,
    /// The superblock's device, decoded from `superblock`.
    pub dev: Option<DevId>,
    /// `filename:` as printed.
    pub filename: Option<String>,
}

/// The `info` file fields this code reports. Unrecognised keys are ignored:
/// nothing here decides what is destroyed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NfsClientInfo {
    pub clientid: Option<String>,
    pub address: Option<String>,
    pub name: Option<String>,
    pub status: Option<String>,
    pub minor_version: Option<String>,
}

/// One client found by a scan, with all of its state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NfsClient {
    pub id: NfsClientId,
    pub info: NfsClientInfo,
    pub states: Vec<NfsState>,
}

/// The result of reading nfsd's client table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NfsScan {
    /// `false` when `/proc/fs/nfsd/clients` does not exist — nfsd is not
    /// running (or its filesystem is not mounted), so no client can hold
    /// state on anything.
    pub available: bool,
    pub clients: Vec<NfsClient>,
}

/// A client holding state on the dataset being examined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NfsClientHold {
    pub client_id: NfsClientId,
    /// The `clientid` from the client's `info` (`0x…`): nfsd's own id for the
    /// client record, unique to it within the server's boot. Together with
    /// `name` and `address` it tells whether a directory id that is seen again
    /// still belongs to the same client — nfsd reuses directory ids.
    pub clientid: Option<String>,
    pub name: Option<String>,
    pub address: Option<String>,
    /// The state this client holds on the dataset's devices.
    pub held: Vec<NfsState>,
    /// Everything else the client holds on this server — what an `expire`
    /// would also drop.
    pub other: Vec<NfsState>,
}

// ---------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------

/// Strip one pair of surrounding double quotes, if present.
fn unquote(v: &str) -> &str {
    v.strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(v)
}

/// Parse a client's `info` file (`key: value` per row).
pub fn parse_client_info(text: &str) -> NfsClientInfo {
    parse_client_info_rows(text.lines())
}

/// [`parse_client_info`] over rows that have already been split.
fn parse_client_info_rows<'a>(rows: impl IntoIterator<Item = &'a str>) -> NfsClientInfo {
    let mut info = NfsClientInfo::default();
    for line in rows {
        let Some((key, value)) = line.split_once(": ") else {
            continue;
        };
        let value = Some(unquote(value).to_string());
        match key {
            "clientid" => info.clientid = value,
            "address" => info.address = value,
            "name" => info.name = value,
            "status" => info.status = value,
            "minor version" => info.minor_version = value,
            _ => {}
        }
    }
    info
}

/// Parse `superblock:`'s `"<maj hex>:<min hex>:<inode>"` into the device.
///
/// # Errors
/// [`FsError::Parse`] unless the value has three `:`-separated parts, the
/// first two hex.
pub fn parse_superblock(superblock: &str) -> Result<DevId, FsError> {
    let bad = || FsError::Parse(format!("unexpected nfsd superblock {superblock:?}"));
    let mut parts = superblock.split(':');
    let (Some(maj), Some(min), Some(ino), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad());
    };
    if ino.is_empty() {
        return Err(bad());
    }
    let hex = |s: &str| {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad());
        }
        u32::from_str_radix(s, 16).map_err(|_| bad())
    };
    Ok(DevId {
        major: hex(maj)?,
        minor: hex(min)?,
    })
}

/// What opens a row's device. Everything before it is kernel-generated bare
/// words; everything after it is report text.
const SUPERBLOCK_KEY: &str = "superblock: \"";

/// The keys that open a row's free text. Their values are client- or
/// file-supplied and may contain anything, `superblock` included.
const FREE_TEXT_KEYS: [&str; 2] = ["filename: \"", "owner: \""];

/// The kernel-generated part of `s`: everything before the first
/// [`FREE_TEXT_KEYS`] field, or all of `s` when it has none. A
/// `superblock` that appears only after this is report text, never a device.
fn kernel_head(s: &str) -> &str {
    let end = FREE_TEXT_KEYS
        .iter()
        .filter_map(|k| s.find(k))
        .min()
        .unwrap_or(s.len());
    &s[..end]
}

/// What the kernel prints for `type`, `access` and `deny` values and for bare
/// flags: letters, digits, `-` and `_`.
fn is_word(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The fields this module reports from a row's kernel-generated head.
#[derive(Default)]
struct Head<'a> {
    kind: Option<&'a str>,
    access: Option<&'a str>,
}

/// Read the head of a row — the `type: …, access: …` pairs and bare flags that
/// come before `superblock:`. The first `type` / `access` wins. `None` if any
/// token is not a bare `word` or `word: word`.
fn parse_head(head: &str) -> Option<Head<'_>> {
    let mut parsed = Head::default();
    if head.is_empty() {
        return Some(parsed);
    }
    for token in head.split(", ") {
        match token.split_once(": ") {
            Some((key, value)) if is_word(key) && is_word(value) => match key {
                "type" => {
                    parsed.kind.get_or_insert(value);
                }
                "access" => {
                    parsed.access.get_or_insert(value);
                }
                _ => {}
            },
            None if is_word(token) => {}
            _ => return None,
        }
    }
    Some(parsed)
}

/// The `filename` that follows a row's superblock, if the row has the usual
/// `, filename: "<name>"` there. The name is the file's own path — it may
/// contain `"` and `, ` — so it ends at the `owner` that follows it, or else
/// at the last `"`. Report text only: nothing decides on it.
fn filename_of(tail: &str) -> Option<String> {
    let name = tail.strip_prefix(", filename: \"")?;
    let end = name.find("\", owner: \"").or_else(|| name.rfind('"'))?;
    Some(name[..end].to_string())
}

/// Parse one `states` row. `None`: not a row this parser can read.
fn parse_state_line(line: &str) -> Option<Result<NfsState, FsError>> {
    let rest = line.strip_prefix("- ")?;
    let (stateid, body) = rest.split_once(": ")?;
    let hex = stateid.strip_prefix("0x")?;
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let inner = body.strip_prefix("{ ")?.strip_suffix(" }")?;
    // Only the kernel-generated head can name the device: a `superblock: "`
    // inside an `owner` or `filename` value is that value's text.
    let (head, device, filename) = match kernel_head(inner).find(SUPERBLOCK_KEY) {
        // No superblock: nothing to attribute to a dataset.
        None => (parse_head(inner)?, None, None),
        Some(at) => {
            let head = if at == 0 {
                ""
            } else {
                inner[..at].strip_suffix(", ")?
            };
            let head = parse_head(head)?;
            let after = &inner[at + SUPERBLOCK_KEY.len()..];
            let close = after.find('"')?;
            let superblock = &after[..close];
            let dev = match parse_superblock(superblock) {
                Ok(dev) => dev,
                Err(e) => return Some(Err(e)),
            };
            (
                head,
                Some((superblock, dev)),
                filename_of(&after[close + 1..]),
            )
        }
    };
    Some(Ok(NfsState {
        stateid: stateid.to_string(),
        kind: head.kind.map(str::to_string),
        access: head.access.map(str::to_string),
        superblock: device.map(|(superblock, _)| superblock.to_string()),
        dev: device.map(|(_, dev)| dev),
        filename,
    }))
}

/// Parse a client's `states` file.
///
/// # Errors
/// [`FsError::Parse`] for a row whose kernel-generated head (before any
/// `filename: "` / `owner: "`) mentions `superblock` but is not in the
/// expected shape (see the module docs: the format is unverified, and a
/// skipped row is an unreported delegation).
pub fn parse_states(text: &str) -> Result<Vec<NfsState>, FsError> {
    parse_state_rows(text.lines())
}

/// [`parse_states`] over rows that have already been split.
fn parse_state_rows<'a>(rows: impl IntoIterator<Item = &'a str>) -> Result<Vec<NfsState>, FsError> {
    let mut states = Vec::new();
    for line in rows {
        if line.is_empty() {
            continue;
        }
        match parse_state_line(line) {
            Some(Ok(state)) => states.push(state),
            Some(Err(e)) => return Err(e),
            // Fail closed only on a superblock the kernel printed: the word
            // inside a client's quoted `owner` (or a `filename`) is free text.
            None if kernel_head(line).contains("superblock") => {
                return Err(FsError::Parse(format!(
                    "unrecognised nfsd states row {line:?}: it names a superblock but is not in \
                     the expected `- 0x<stateid>: {{ key: value, … }}` shape; refusing to \
                     report NFS state from a partial reading"
                )));
            }
            None => {}
        }
    }
    Ok(states)
}

/// Parse the `grep -r -H` dump of [`NFSD_CLIENTS_DIR`] into clients.
///
/// Every row must be `/proc/fs/nfsd/clients/<id>/<info|states>:<content>`.
///
/// # Errors
/// [`FsError::Parse`] for a row from any other file, a non-numeric client
/// id, or a `states` row [`parse_states`] refuses.
pub fn parse_clients_dump(text: &str) -> Result<Vec<NfsClient>, FsError> {
    let prefix = format!("{NFSD_CLIENTS_DIR}/");
    // Each client's `info` and `states` rows, exactly as the splitter left them.
    let mut rows: BTreeMap<NfsClientId, (Vec<&str>, Vec<&str>)> = BTreeMap::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let bad = || FsError::Parse(format!("unexpected nfsd client dump row {line:?}"));
        let rest = line.strip_prefix(&prefix).ok_or_else(bad)?;
        let (id, rest) = rest.split_once('/').ok_or_else(bad)?;
        let id = NfsClientId::parse(id)?;
        let (file, content) = rest.split_once(':').ok_or_else(bad)?;
        let entry = rows.entry(id).or_default();
        match file {
            "info" => entry.0.push(content),
            "states" => entry.1.push(content),
            _ => return Err(bad()),
        }
    }
    rows.into_iter()
        .map(|(id, (info, states))| {
            Ok(NfsClient {
                id,
                info: parse_client_info_rows(info),
                states: parse_state_rows(states)?,
            })
        })
        .collect()
}

/// The clients holding state on any of `devs`, each with its other state.
pub fn holds_on(clients: &[NfsClient], devs: &[DevId]) -> Vec<NfsClientHold> {
    let on_devs = |s: &NfsState| s.dev.is_some_and(|d| devs.contains(&d));
    clients
        .iter()
        // Most clients hold nothing here: no state of theirs is copied.
        .filter(|c| c.states.iter().any(on_devs))
        .map(|c| {
            let (held, other) = c.states.iter().cloned().partition(on_devs);
            NfsClientHold {
                client_id: c.id,
                clientid: c.info.clientid.clone(),
                name: c.info.name.clone(),
                address: c.info.address.clone(),
                held,
                other,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Remote operations
// ---------------------------------------------------------------------------

/// The one read: every client's `info` and `states`, walked by `grep` as
/// root. `-a` keeps a stray binary byte from turning a row into "Binary file
/// matches".
pub(crate) fn scan_cmd() -> Result<RemoteCmd, SshError> {
    GREP.cmd()
        .push_literal(frag!("-r -a -H --include=info --include=states -e"))
        .arg("")?
        .push_literal(frag!("--"))
        .arg(NFSD_CLIENTS_DIR)
}

/// `sudo tee /proc/fs/nfsd/clients/<id>/ctl >/dev/null`, to be run with
/// [`EXPIRE_STDIN`] on stdin.
pub(crate) fn expire_cmd(id: NfsClientId) -> Result<RemoteCmd, SshError> {
    Ok(TEE
        .cmd()
        .arg(&format!("{NFSD_CLIENTS_DIR}/{id}/ctl"))?
        .push_literal(frag!(">/dev/null")))
}

/// What is written to a client's `ctl` to expire it.
pub(crate) const EXPIRE_STDIN: &[u8] = b"expire\n";

/// `test -e /proc/fs/nfsd/unlock_filesystem`, unprivileged: exit 0 when nfsd
/// offers the file, exit 1 when it does not.
///
/// The probe exists because the write cannot say so itself: `tee` opens its
/// path `O_CREAT`, and nfsd's filesystem has no `create`, so a missing file
/// fails the open with "Permission denied" (the kernel's `lookup_open`; from
/// reading the source, not observed), indistinguishable from a real refusal.
pub(crate) fn unlock_probe_cmd() -> Result<RemoteCmd, SshError> {
    RemoteCmd::new("test")?
        .push_literal(frag!("-e"))
        .arg(NFSD_UNLOCK_FILESYSTEM)
}

/// `sudo tee /proc/fs/nfsd/unlock_filesystem >/dev/null`, to be run with
/// [`unlock_stdin`] of a mount point on stdin.
pub(crate) fn unlock_cmd() -> Result<RemoteCmd, SshError> {
    Ok(TEE
        .cmd()
        .arg(NFSD_UNLOCK_FILESYSTEM)?
        .push_literal(frag!(">/dev/null")))
}

/// What is written to [`NFSD_UNLOCK_FILESYSTEM`] to release the state nfsd
/// holds on the filesystem mounted at `mount_point`: the path as one word of
/// nfsd's `qword` syntax — space, tab, newline and backslash as three-digit
/// octal escapes, which the kernel's `qword_get` decodes — then a newline.
pub(crate) fn unlock_stdin(mount_point: &str) -> Vec<u8> {
    let mut v = encode_octal_escapes(mount_point).into_bytes();
    v.push(b'\n');
    v
}

const SCAN_CONTEXT: &str = "Failed to read NFSv4 client state";

/// What one run of [`scan_cmd`] amounted to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanExit {
    /// Exit 0: every file was read.
    Read,
    /// Exit 1 with nothing on stderr: nfsd is running with no client rows.
    NoClients,
    /// Exit 2, and the only complaint is that [`NFSD_CLIENTS_DIR`] itself does
    /// not exist: nfsd is not serving NFSv4 state.
    NotRunning,
    /// Exit 2, and every complaint is a path under the client table that
    /// vanished mid-walk — a client expired between `readdir` and `open`. The
    /// output is a partial reading and is discarded.
    Raced,
    /// Anything else.
    Failed,
}

/// Classify a `grep -r` exit over the client table. `stderr` is read a row at
/// a time: a complaint counts only if the whole row is `grep: <path>: No such
/// file or directory` with `<path>` the table or something under it.
fn classify_scan_exit(code: i32, stderr: &str) -> ScanExit {
    match code {
        0 => ScanExit::Read,
        1 if stderr.is_empty() => ScanExit::NoClients,
        2 => {
            let under = format!("{NFSD_CLIENTS_DIR}/");
            let mut rows = 0;
            let mut table_only = true;
            for row in stderr.lines() {
                let Some(path) = row
                    .strip_prefix("grep: ")
                    .and_then(|r| r.strip_suffix(": No such file or directory"))
                else {
                    return ScanExit::Failed;
                };
                rows += 1;
                if path != NFSD_CLIENTS_DIR {
                    if !path.starts_with(&under) {
                        return ScanExit::Failed;
                    }
                    table_only = false;
                }
            }
            match (rows, table_only) {
                (0, _) => ScanExit::Failed,
                (_, true) => ScanExit::NotRunning,
                (_, false) => ScanExit::Raced,
            }
        }
        _ => ScanExit::Failed,
    }
}

/// Read nfsd's client table on `mgr`'s node.
///
/// A client expiring under the walk makes `grep` exit 2 with a partial dump;
/// that dump is discarded and the table read again, up to [`SCAN_ATTEMPTS`]
/// times.
///
/// # Errors
/// - [`FsError::ZfsOp`] carrying the [`SshError`] for a transport failure or
///   an unexpected exit (a `Connection`/`Timeout` still classifies as
///   unreachable), including a table that vanished under every attempt.
/// - [`FsError::Parse`] for output the parser refuses.
pub(crate) async fn scan(mgr: &ZfsManager) -> Result<NfsScan, FsError> {
    let cmd = scan_cmd()?;
    let mut attempt = 1;
    loop {
        let (code, stdout, stderr, cause) =
            match mgr.runner().run_remote(mgr.host(), mgr.user(), &cmd).await {
                Ok(out) => (out.exit_code, out.stdout, out.stderr, None),
                Err(SshError::RemoteExit { node, code, stderr }) => (
                    code,
                    String::new(),
                    stderr.clone(),
                    Some(SshError::RemoteExit { node, code, stderr }),
                ),
                Err(e) => return Err(FsError::zfs_op(SCAN_CONTEXT, e)),
            };
        match classify_scan_exit(code, &stderr) {
            ScanExit::Read => {
                return Ok(NfsScan {
                    available: true,
                    clients: parse_clients_dump(&stdout)?,
                });
            }
            ScanExit::NoClients => {
                return Ok(NfsScan {
                    available: true,
                    clients: Vec::new(),
                });
            }
            ScanExit::NotRunning => return Ok(NfsScan::default()),
            ScanExit::Raced if attempt < SCAN_ATTEMPTS => attempt += 1,
            ScanExit::Raced | ScanExit::Failed => {
                return Err(match cause {
                    Some(cause) => FsError::zfs_op(SCAN_CONTEXT, cause),
                    None => FsError::Zfs(format!("{SCAN_CONTEXT}: exit {code}\nstderr: {stderr}")),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::ssh::{MockSshRunner, SshOutput};

    const DELEG: &str = "- 0x00000001aabbccdd00000002: { type: deleg, access: r, superblock: \"00:d9:80\", filename: \"/.env\" }";

    #[test]
    fn parses_the_issue_delegation_row() {
        let states = parse_states(DELEG).unwrap();
        assert_eq!(states.len(), 1);
        let s = &states[0];
        assert_eq!(s.stateid, "0x00000001aabbccdd00000002");
        assert_eq!(s.kind.as_deref(), Some("deleg"));
        assert_eq!(s.access.as_deref(), Some("r"));
        assert_eq!(s.superblock.as_deref(), Some("00:d9:80"));
        assert_eq!(
            s.dev,
            Some(DevId {
                major: 0,
                minor: 0xd9
            })
        );
        assert_eq!(s.filename.as_deref(), Some("/.env"));
    }

    #[test]
    fn filenames_keep_spaces_commas_and_trailing_whitespace() {
        let row = "- 0x01: { type: open, access: rw, deny: --, superblock: \"00:2e:12\", filename: \"/my dir/a, b \", owner: \"x\\\"y\" }";
        let s = &parse_states(row).unwrap()[0];
        assert_eq!(s.filename.as_deref(), Some("/my dir/a, b "));
        assert_eq!(s.kind.as_deref(), Some("open"));
    }

    #[test]
    fn every_row_shape_the_kernel_prints_parses() {
        for (row, kind) in [
            (
                "- 0x03: { type: lock, superblock: \"fd:04:393219\", filename: \"dir/f\", owner: \"lock id:\\000\\000\" }",
                "lock",
            ),
            (
                "- 0x04: { type: layout, superblock: \"fd:04:7\", filename: \"dir/f\" }",
                "layout",
            ),
            (
                "- 0x05: { type: deleg, access: w, superblock: \"00:d9:80\", filename: \"/x\", admin-revoked }",
                "deleg",
            ),
            (
                "- 0x06: { type: open, access: r, deny: --, superblock: \"00:d9:80\", filename: \"/x\", owner: \"o\", admin-revoked }",
                "open",
            ),
        ] {
            let states = parse_states(row).unwrap();
            assert_eq!(states.len(), 1, "{row:?}");
            assert_eq!(states[0].kind.as_deref(), Some(kind), "{row:?}");
            assert!(states[0].dev.is_some(), "{row:?}");
            assert_eq!(
                states[0].filename.as_deref().map(str::is_empty),
                Some(false),
                "{row:?}"
            );
        }
    }

    #[test]
    fn a_filename_cannot_change_which_device_a_state_is_attributed_to() {
        // The kernel prints the name raw: `"` and a second `superblock: "`
        // inside it are data, and the first superblock wins.
        let quoted = "- 0x07: { type: deleg, access: r, superblock: \"00:d9:80\", filename: \"dir/He said \"hi\".txt\" }";
        let s = &parse_states(quoted).unwrap()[0];
        assert_eq!(s.filename.as_deref(), Some("dir/He said \"hi\".txt"));
        assert_eq!(
            s.dev,
            Some(DevId {
                major: 0,
                minor: 0xd9
            })
        );

        let spoofed = "- 0x08: { type: deleg, access: r, superblock: \"00:d9:80\", filename: \"a\", superblock: \"00:01:5\" }";
        let s = &parse_states(spoofed).unwrap()[0];
        assert_eq!(s.superblock.as_deref(), Some("00:d9:80"));
        assert_eq!(
            s.dev,
            Some(DevId {
                major: 0,
                minor: 0xd9
            })
        );

        // …and the free text cannot masquerade as the head: a row whose bare
        // words are not bare words is refused, not reinterpreted.
        let forged_head = "- 0x09: { type: \"deleg\", superblock: \"00:d9:80\", filename: \"a\" }";
        assert!(matches!(parse_states(forged_head), Err(FsError::Parse(_))));
    }

    #[test]
    fn a_carriage_return_is_not_stripped_and_fails_loudly() {
        // `lines()` removes one `\r\n`; a second `\r` is data, and the row no
        // longer ends in ` }` — it must not parse as if it did.
        assert!(matches!(
            parse_states(&format!("{DELEG}\r\r\n")),
            Err(FsError::Parse(_))
        ));
        assert_eq!(parse_states(&format!("{DELEG}\r\n")).unwrap().len(), 1);
    }

    #[test]
    fn the_dump_does_not_split_a_row_a_second_time() {
        // The same rule through `parse_clients_dump`: re-joining a client's
        // rows with `\n` and splitting again would eat the second `\r`.
        let row = format!("/proc/fs/nfsd/clients/5/states:{DELEG}");
        assert!(matches!(
            parse_clients_dump(&format!("{row}\r\r\n")),
            Err(FsError::Parse(_))
        ));
        assert_eq!(
            parse_clients_dump(&format!("{row}\r\n")).unwrap()[0]
                .states
                .len(),
            1
        );
    }

    #[test]
    fn an_unrecognised_row_naming_a_superblock_is_an_error() {
        for row in [
            "0x01: { type: deleg, superblock: \"00:d9:80\" }",
            "- 0x01: type: deleg, superblock: \"00:d9:80\"",
            "- 0x01: { type: deleg, superblock: \"00:d9\" }",
            "- 0x01: { type: deleg, superblock: \"zz:d9:80\" }",
            "- 0x01: { type: deleg, superblock: \"00:d9:80\"",
            "- 0x01: { type: deleg, superblock: 00:d9:80 }",
            // A file name with a newline in it splits the row in two.
            "- 0x01: { type: deleg, access: r, superblock: \"00:d9:80\", filename: \"a",
        ] {
            assert!(
                matches!(parse_states(row), Err(FsError::Parse(_))),
                "{row:?}"
            );
        }
    }

    /// An NFS client's `owner` is opaque text it chose: the word `superblock`
    /// in it — even a whole `superblock: "…"` — is neither a device nor a
    /// reason to fail the scan.
    #[test]
    fn superblock_inside_an_owner_is_report_text() {
        for row in [
            "- 0x01: { type: open, access: rw, deny: --, owner: \"my superblock owner\" }",
            "- 0x02: { type: lock, owner: \"x, superblock: \"00:01:5\" }",
            "- 0x03: { type: open, owner: \"superblock: 00:d9:80\", admin-revoked }",
        ] {
            assert_eq!(parse_states(row).unwrap(), Vec::new(), "{row:?}");
            let dump = format!("/proc/fs/nfsd/clients/5/states:{row}\n");
            let clients = parse_clients_dump(&dump).unwrap();
            assert!(clients[0].states.is_empty(), "{row:?}");
        }
        // A real superblock before the owner still decides the device, and a
        // second one inside the owner does not override it.
        let row = "- 0x04: { type: open, access: r, deny: --, superblock: \"00:d9:80\", filename: \"/x\", owner: \"superblock: \"00:01:5\" }";
        let s = &parse_states(row).unwrap()[0];
        assert_eq!(s.superblock.as_deref(), Some("00:d9:80"));
        assert_eq!(
            s.dev,
            Some(DevId {
                major: 0,
                minor: 0xd9
            })
        );
        // A malformed superblock the kernel head prints is still refused, with
        // or without an owner after it.
        for row in [
            "- 0x05: { type: deleg, superblock: \"00:d9\", owner: \"o\" }",
            "- 0x06: { type: deleg, superblock: 00:d9:80, owner: \"superblock\" }",
        ] {
            assert!(
                matches!(parse_states(row), Err(FsError::Parse(_))),
                "{row:?}"
            );
        }
    }

    #[test]
    fn rows_without_a_superblock_are_ignored_or_kept_without_a_device() {
        let states = parse_states(
            "something else\n- 0x02: { type: layout }\n- 0x03: { type: open, closed }\n",
        )
        .unwrap();
        assert_eq!(states.len(), 2);
        assert!(states.iter().all(|s| s.dev.is_none()));
    }

    #[test]
    fn the_superblock_device_is_hex_where_mountinfos_is_decimal() {
        let dev = |major, minor| DevId { major, minor };
        assert_eq!(parse_superblock("00:d9:80").unwrap(), dev(0, 217));
        assert_ne!(parse_superblock("00:da:80").unwrap(), dev(0, 217));
        assert_eq!(parse_superblock("103:1:5").unwrap(), dev(259, 1));
        assert!(parse_superblock("0xd9").is_err());
    }

    #[test]
    fn info_parses_quoted_fields() {
        let info = parse_client_info(
            "clientid: 0x6d0c\naddress: \"192.168.1.10:833\"\nstatus: confirmed\nname: \"Linux NFSv4.2 bravo\"\nminor version: 2\n",
        );
        assert_eq!(info.address.as_deref(), Some("192.168.1.10:833"));
        assert_eq!(info.name.as_deref(), Some("Linux NFSv4.2 bravo"));
        assert_eq!(info.minor_version.as_deref(), Some("2"));
    }

    fn dump() -> String {
        format!(
            "/proc/fs/nfsd/clients/5/info:clientid: 0x1\n\
             /proc/fs/nfsd/clients/5/info:name: \"Linux NFSv4.2 bravo\"\n\
             /proc/fs/nfsd/clients/5/states:{DELEG}\n\
             /proc/fs/nfsd/clients/5/states:- 0x03: {{ type: open, access: rw, superblock: \"00:2e:7\", filename: \"/other\" }}\n\
             /proc/fs/nfsd/clients/9/info:name: \"Linux NFSv4.2 courier\"\n\
             /proc/fs/nfsd/clients/9/states:- 0x04: {{ type: open, access: r, superblock: \"00:2e:9\", filename: \"/x\" }}\n"
        )
    }

    #[test]
    fn dump_groups_rows_by_client_and_attributes_holds() {
        let clients = parse_clients_dump(&dump()).unwrap();
        assert_eq!(clients.len(), 2);
        let holds = holds_on(
            &clients,
            &[DevId {
                major: 0,
                minor: 0xd9,
            }],
        );
        assert_eq!(holds.len(), 1, "client 9 holds only other-dataset state");
        assert_eq!(holds[0].client_id, NfsClientId::from(5));
        assert_eq!(holds[0].held.len(), 1);
        assert_eq!(holds[0].other.len(), 1);
        assert_eq!(holds[0].other[0].filename.as_deref(), Some("/other"));
        assert_eq!(holds[0].name.as_deref(), Some("Linux NFSv4.2 bravo"));
    }

    /// `states` rows captured from charlie (Ubuntu 24.04, kernel 7.0.0-34-generic,
    /// client bravo over NFSv4.2) by
    /// `sudo grep -r -a -H --include=info --include=states -e '' -- /proc/fs/nfsd/clients`.
    fn charlie_dump() -> String {
        let p = "/proc/fs/nfsd/clients/15";
        [
            format!("{p}/info:clientid: 0xe013b96a71f21bdd"),
            format!("{p}/info:address: \"192.168.1.10:833\""),
            format!("{p}/info:name: \"Linux NFSv4.2 bravo\""),
            format!("{p}/info:minor version: 2"),
            format!(
                r#"{p}/states:- 0x00000001e013b96a71f21bdd908d0000: {{ type: deleg, access: r, admin-revoked }}"#
            ),
            format!(
                r#"{p}/states:- 0x00000001e013b96a71f21bdd8e150400: {{ type: deleg, access: r, superblock: "00:2c:34", filename: "/" }}"#
            ),
            format!(
                r#"{p}/states:- 0x00000001e013b96a71f21bdd912d0400: {{ type: deleg, access: r, superblock: "00:7a:3700", filename: "shadercache/8870" }}"#
            ),
            format!(
                r#"{p}/states:- 0x00000001e013b96a71f21bdd9a380400: {{ type: deleg, access: ra, superblock: "00:7a:34775", filename: "/libraryfolder.vdf" }}"#
            ),
            format!(
                r#"{p}/states:- 0x00000001e013b96a71f21bdd74390400: {{ type: deleg, access: ra }}"#
            ),
            format!(
                r#"{p}/states:- 0x00000002e013b96a71f21bdd10380400: {{ type: open, access: r-, deny: --, superblock: "00:14b:1028", filename: "/.nfs000000000000040400000001", owner: "open id:\x00\x00\x00\xa4\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00Q\xff\x86=\xbfS" }}"#
            ),
            format!(
                r#"{p}/states:- 0x00000004e013b96a71f21bdd493a0400: {{ type: open, access: r-, deny: --, superblock: "00:5c:149", filename: "data/triage.db", owner: "open id:\x00\x00\x00\x9f\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00S\xbdUC\x02\xab" }}"#
            ),
        ]
        .join("\n")
            + "\n"
    }

    #[test]
    fn the_charlie_dump_parses_with_every_row_shape_the_kernel_printed() {
        let clients = parse_clients_dump(&charlie_dump()).unwrap();
        assert_eq!(clients.len(), 1);
        let c = &clients[0];
        assert_eq!(c.id, NfsClientId::from(15));
        assert_eq!(c.info.name.as_deref(), Some("Linux NFSv4.2 bravo"));
        assert_eq!(c.info.minor_version.as_deref(), Some("2"));
        assert_eq!(c.states.len(), 7);

        // Rows without a superblock are kept, with no device: nothing can
        // attribute them to a dataset.
        let (revoked, bare) = (&c.states[0], &c.states[4]);
        assert_eq!(revoked.kind.as_deref(), Some("deleg"));
        assert!(revoked.dev.is_none() && revoked.superblock.is_none());
        assert_eq!(bare.access.as_deref(), Some("ra"));
        assert!(bare.dev.is_none() && bare.filename.is_none());

        // A filename may be a relative component, not a full path.
        assert_eq!(c.states[2].filename.as_deref(), Some("shadercache/8870"));
        assert_eq!(c.states[1].filename.as_deref(), Some("/"));

        // The superblock minor may be three hex digits.
        let open = &c.states[5];
        assert_eq!(open.superblock.as_deref(), Some("00:14b:1028"));
        assert_eq!(
            open.dev,
            Some(DevId {
                major: 0,
                minor: 0x14b
            })
        );
        // An open row carries `deny:` and an `owner:` with `\x00` escapes (the
        // backslashes are literal text); the owner does not leak into the
        // filename.
        assert_eq!(open.kind.as_deref(), Some("open"));
        assert_eq!(open.access.as_deref(), Some("r-"));
        assert_eq!(
            open.filename.as_deref(),
            Some("/.nfs000000000000040400000001")
        );
        assert_eq!(c.states[6].filename.as_deref(), Some("data/triage.db"));
    }

    #[test]
    fn holds_on_picks_the_charlie_rows_of_the_given_device() {
        let clients = parse_clients_dump(&charlie_dump()).unwrap();
        let dev = |minor| DevId { major: 0, minor };

        let holds = holds_on(&clients, &[dev(0x7a)]);
        assert_eq!(holds.len(), 1);
        assert_eq!(holds[0].client_id, NfsClientId::from(15));
        assert_eq!(holds[0].held.len(), 2);
        assert!(
            holds[0]
                .held
                .iter()
                .all(|s| s.superblock.as_deref().unwrap().starts_with("00:7a:"))
        );
        // Everything else the client holds, the rows with no device included,
        // is what an expiry would also drop.
        assert_eq!(holds[0].other.len(), 5);
        assert_eq!(holds[0].name.as_deref(), Some("Linux NFSv4.2 bravo"));

        // The three-digit minor is matched as 0x14b, not truncated to 0x14.
        let holds = holds_on(&clients, &[dev(0x14b)]);
        assert_eq!(holds[0].held.len(), 1);
        assert_eq!(
            holds[0].held[0].filename.as_deref(),
            Some("/.nfs000000000000040400000001")
        );
        assert!(holds_on(&clients, &[dev(0x14)]).is_empty());

        // A device the client has no state on, and one that only the
        // device-less rows could be thought to belong to.
        assert!(holds_on(&clients, &[dev(0xd9)]).is_empty());
        assert!(holds_on(&clients, &[]).is_empty());

        // Several devices at once.
        let holds = holds_on(&clients, &[dev(0x2c), dev(0x5c)]);
        assert_eq!(holds[0].held.len(), 2);
        assert_eq!(holds[0].other.len(), 5);
    }

    #[test]
    fn dump_rows_from_unexpected_files_are_errors() {
        for bad in [
            "/proc/fs/nfsd/clients/5/ctl:x",
            "/proc/fs/nfsd/clients/x5/info:name: a",
            "/etc/passwd:root",
        ] {
            assert!(parse_clients_dump(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn client_id_is_digits_only() {
        assert!(NfsClientId::parse("12").is_ok());
        for bad in ["", "-1", "1/../2", "0x1", " 1"] {
            assert!(NfsClientId::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(NfsClientId::from(42).to_string(), "42");
    }

    #[test]
    fn commands_render_as_expected() {
        assert_eq!(
            scan_cmd().unwrap().build(),
            "sudo grep -r -a -H --include=info --include=states -e '' -- /proc/fs/nfsd/clients"
        );
        assert_eq!(
            expire_cmd(NfsClientId::from(42)).unwrap().build(),
            "sudo tee /proc/fs/nfsd/clients/42/ctl >/dev/null"
        );
        assert_eq!(
            unlock_probe_cmd().unwrap().build(),
            "test -e /proc/fs/nfsd/unlock_filesystem"
        );
        assert_eq!(
            unlock_cmd().unwrap().build(),
            "sudo tee /proc/fs/nfsd/unlock_filesystem >/dev/null"
        );
    }

    #[test]
    fn an_unlocked_mount_point_is_one_qword_with_its_whitespace_kept() {
        assert_eq!(unlock_stdin("/pool/app"), b"/pool/app\n");
        // A space would end the word; a trailing one is still data.
        assert_eq!(
            unlock_stdin("/tank/my app \\x"),
            b"/tank/my\\040app\\040\\134x\n"
        );
    }

    const TABLE_GONE: &str = "grep: /proc/fs/nfsd/clients: No such file or directory";
    const CLIENT_GONE: &str = "grep: /proc/fs/nfsd/clients/5/states: No such file or directory";

    #[test]
    fn scan_exit_classification() {
        assert_eq!(classify_scan_exit(0, ""), ScanExit::Read);
        assert_eq!(classify_scan_exit(1, ""), ScanExit::NoClients);
        assert_eq!(
            classify_scan_exit(1, "sudo: a password is required"),
            ScanExit::Failed
        );
        assert_eq!(classify_scan_exit(2, TABLE_GONE), ScanExit::NotRunning);
        // A client directory vanishing is not "nfsd is not running".
        assert_eq!(classify_scan_exit(2, CLIENT_GONE), ScanExit::Raced);
        assert_eq!(
            classify_scan_exit(2, &format!("{CLIENT_GONE}\n{TABLE_GONE}")),
            ScanExit::Raced
        );
        // Anything that is not wholly a vanished path under the table fails.
        for stderr in [
            "",
            "grep: /etc/shadow: No such file or directory",
            "grep: /proc/fs/nfsd/clientsX/5: No such file or directory",
            "grep: /proc/fs/nfsd/clients/5/states: Permission denied",
            &format!("{CLIENT_GONE}\nsudo: unable to resolve host charlie"),
        ] {
            assert_eq!(
                classify_scan_exit(2, stderr),
                ScanExit::Failed,
                "{stderr:?}"
            );
        }
        assert_eq!(classify_scan_exit(3, TABLE_GONE), ScanExit::Failed);
    }

    fn exit(code: i32, stderr: &str) -> Result<SshOutput, SshError> {
        Err(SshError::RemoteExit {
            node: "charlie".into(),
            code,
            stderr: stderr.into(),
        })
    }

    fn mgr(responses: Vec<Result<SshOutput, SshError>>) -> (Arc<MockSshRunner>, ZfsManager) {
        let runner = Arc::new(MockSshRunner::new(responses));
        let mgr = ZfsManager::new(runner.clone(), "charlie", "deployer", Vec::new(), None);
        (runner, mgr)
    }

    #[tokio::test]
    async fn scan_reads_the_table_once_when_nothing_races() {
        let (runner, mgr) = mgr(vec![Ok(SshOutput::ok(&dump()))]);
        let scan = scan(&mgr).await.unwrap();
        assert!(scan.available);
        assert_eq!(scan.clients.len(), 2);
        assert_eq!(runner.recorded_calls().len(), 1);
    }

    #[tokio::test]
    async fn a_client_expiring_under_the_walk_is_read_again_not_reported_as_no_nfsd() {
        let (runner, mgr) = mgr(vec![exit(2, CLIENT_GONE), Ok(SshOutput::ok(&dump()))]);
        let scan = scan(&mgr).await.unwrap();
        assert!(scan.available, "the table exists; one client left it");
        assert_eq!(scan.clients.len(), 2, "the second reading is the answer");
        assert_eq!(runner.recorded_calls().len(), 2);
    }

    #[tokio::test]
    async fn a_table_that_never_holds_still_is_an_error_after_the_attempts() {
        let (runner, mgr) = mgr(vec![
            exit(2, CLIENT_GONE),
            exit(2, CLIENT_GONE),
            exit(2, CLIENT_GONE),
            Ok(SshOutput::ok(&dump())),
        ]);
        let err = scan(&mgr).await.unwrap_err();
        assert!(matches!(err, FsError::ZfsOp { .. }), "{err:?}");
        assert!(err.ssh_source().is_some(), "the transport error is kept");
        assert_eq!(runner.recorded_calls().len(), SCAN_ATTEMPTS);
    }

    #[tokio::test]
    async fn only_the_missing_table_itself_means_nfsd_is_not_running() {
        let (runner, mgr) = mgr(vec![exit(2, TABLE_GONE)]);
        let scan = scan(&mgr).await.unwrap();
        assert!(!scan.available);
        assert!(scan.clients.is_empty());
        assert_eq!(runner.recorded_calls().len(), 1);
    }

    #[tokio::test]
    async fn no_clients_is_available_and_empty() {
        let (_, mgr) = mgr(vec![exit(1, "")]);
        let scan = scan(&mgr).await.unwrap();
        assert!(scan.available);
        assert!(scan.clients.is_empty());
    }

    #[tokio::test]
    async fn an_unreachable_node_stays_a_transport_error() {
        let (_, mgr) = mgr(vec![Err(SshError::connection("charlie", "refused"))]);
        let err = scan(&mgr).await.unwrap_err();
        assert!(matches!(
            err.ssh_source(),
            Some(SshError::Connection { .. })
        ));
    }
}
