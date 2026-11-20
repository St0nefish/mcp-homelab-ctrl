//! `/proc/<pid>/mountinfo` (`proc(5)`): parsing, escape decoding, and which
//! mounts another mount covers.
//!
//! A row is
//!
//! ```text
//! 36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue
//! (1)(2)(3)   (4)   (5)      (6)      (7)   (8) (9)   (10)         (11)
//! ```
//!
//! split on single spaces; the kernel writes a space, tab, newline or
//! backslash inside a field as a three-digit octal escape (`\040`), so a
//! split never cuts a name. Rows come from `str::lines()` and are never
//! trimmed (the `line` rule): the last field (super options) runs to the end
//! of the row.
//!
//! The super options are read for one filesystem only, `overlay`: its
//! `upperdir`, `workdir`, `lowerdir` (and the `lowerdir+`/`datadir+` forms)
//! name the directories the overlay keeps in use ([`MountEntry::overlay`]).
//! The kernel escapes an option value like any other field, and also a `,`
//! or `=` inside it (`seq_show_option`), so a split on `,` and then on the
//! first `=` never cuts a path.

use std::collections::{BTreeSet, HashMap};
use std::fmt;

use super::OutputError;
use crate::proto::zfs_ops::OverlayOption;

/// A device number as `major:minor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DevId {
    pub major: u32,
    pub minor: u32,
}

impl DevId {
    /// mountinfo's decimal `major:minor`.
    pub fn parse_decimal(s: &str) -> Option<Self> {
        let (major, minor) = s.split_once(':')?;
        let num = |p: &str| {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                p.parse::<u32>().ok()
            }
        };
        Some(Self {
            major: num(major)?,
            minor: num(minor)?,
        })
    }

    /// A kernel `st_dev` (`dev_t`, the glibc encoding `rustix` returns).
    pub fn from_dev_t(dev: u64) -> Self {
        let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
        let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
        Self {
            major: u32::try_from(major).unwrap_or(u32::MAX),
            minor: u32::try_from(minor).unwrap_or(u32::MAX),
        }
    }
}

impl fmt::Display for DevId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.major, self.minor)
    }
}

/// A decoded path field. `exact` is false when the decoded bytes were not
/// UTF-8 and `text` is a lossy rendering: such a value is shown, never
/// handed back to the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub text: String,
    pub exact: bool,
}

/// One parsed row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub mount_id: u64,
    pub parent_id: u64,
    pub dev: DevId,
    /// Field 4: the root of the mount within its filesystem.
    pub root: Field,
    /// Field 5: the mount point, relative to the reader's root.
    pub mount_point: Field,
    /// Field 5 decoded to the kernel's bytes, whatever they are: what a
    /// path the kernel printed (`/proc/self/fd/N`) is compared with, since
    /// [`Field::text`] is lossy for a name that is not UTF-8.
    pub mount_point_bytes: Vec<u8>,
    /// The optional fields (`shared:N`, `master:N`, …).
    pub optional: Vec<String>,
    pub fs_type: String,
    /// For ZFS, the dataset or `dataset@snapshot`.
    pub source: Field,
    /// For an `overlay` mount, every directory its super options name, in
    /// option order (each `lowerdir` layer on its own). Empty for every other
    /// filesystem.
    pub overlay: Vec<(OverlayOption, Field)>,
}

impl MountEntry {
    /// A ZFS mount of exactly `dataset` (not a descendant, not a snapshot).
    pub fn is_zfs_of(&self, dataset: &str) -> bool {
        self.fs_type == "zfs" && self.source.exact && self.source.text == dataset
    }

    /// A ZFS mount of `dataset`, a descendant, or a snapshot of either.
    pub fn is_zfs_within(&self, dataset: &str) -> bool {
        self.fs_type == "zfs" && self.source.exact && source_within(&self.source.text, dataset)
    }
}

/// `source` is `dataset`, a descendant (`dataset/…`), or a snapshot of
/// either (`…@…`). Component-wise: `tank/app2` is not within `tank/app`.
pub fn source_within(source: &str, dataset: &str) -> bool {
    source
        .strip_prefix(dataset)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || rest.starts_with('@'))
}

/// Decode mountinfo's three-digit octal escapes. A backslash not followed by
/// three octal digits is kept.
pub fn decode_octal(s: &str) -> Field {
    field_of(unescape(s.as_bytes()))
}

/// Decoded bytes as a [`Field`]: exact when they are UTF-8.
fn field_of(out: Vec<u8>) -> Field {
    match String::from_utf8(out) {
        Ok(text) => Field { text, exact: true },
        Err(e) => Field {
            text: String::from_utf8_lossy(e.as_bytes()).into_owned(),
            exact: false,
        },
    }
}

/// [`decode_octal`]'s escape decoding, bytes to bytes.
fn unescape(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..=i + 3].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = (u32::from(b[i + 1] - b'0') << 6)
                | (u32::from(b[i + 2] - b'0') << 3)
                | u32::from(b[i + 3] - b'0');
            if let Ok(byte) = u8::try_from(v) {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// Encode a path as the kernel's `qword_get` (nfsd's write parser) and
/// mountinfo read it: space, tab, newline and backslash as octal escapes.
pub fn encode_octal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            ' ' => out.push_str("\\040"),
            '\t' => out.push_str("\\011"),
            '\n' => out.push_str("\\012"),
            '\\' => out.push_str("\\134"),
            c => out.push(c),
        }
    }
    out
}

/// Parse one row.
///
/// # Errors
///
/// [`OutputError`] for a row with too few fields, no `-` separator, or a
/// non-numeric id or device.
pub fn parse_line(line: &str) -> Result<MountEntry, OutputError> {
    parse_row(line.as_bytes())
}

/// [`parse_line`] over the row's bytes. The kernel escapes only a space,
/// tab, newline and backslash, so a name that is not UTF-8 reaches the
/// table raw; its fields decode to a [`Field`] that is not `exact`, and
/// the row still parses.
fn parse_row(line: &[u8]) -> Result<MountEntry, OutputError> {
    let bad = |why: &str| {
        OutputError::new(
            "mountinfo",
            format!("row {:?}: {why}", String::from_utf8_lossy(line)),
        )
    };
    let fields: Vec<&[u8]> = line.split(|b| *b == b' ').collect();
    let sep = fields
        .iter()
        .skip(6)
        .position(|f| *f == b"-")
        .map(|p| p + 6)
        .ok_or_else(|| bad("no ` - ` separator after six fields"))?;
    if fields.len() < sep + 3 {
        return Err(bad("fewer than two fields after the separator"));
    }
    let id = |s: &[u8]| {
        if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
            return Err(bad("non-numeric mount id"));
        }
        std::str::from_utf8(s)
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| bad("mount id out of range"))
    };
    let decode = |f: &[u8]| field_of(unescape(f));
    let fs_type = decode(fields[sep + 1]);
    if !fs_type.exact {
        return Err(bad("filesystem type is not UTF-8"));
    }
    let overlay = if fs_type.text == "overlay" {
        let opts = fields.get(sep + 3).copied().unwrap_or_default();
        match std::str::from_utf8(opts) {
            Ok(opts) => overlay_dirs(opts),
            // Every directory read from options that are not UTF-8 is
            // marked inexact: none is handed back to the kernel.
            Err(_) => overlay_dirs(&String::from_utf8_lossy(opts))
                .into_iter()
                .map(|(o, f)| (o, Field { exact: false, ..f }))
                .collect(),
        }
    } else {
        Vec::new()
    };
    let dev = std::str::from_utf8(fields[2])
        .ok()
        .and_then(DevId::parse_decimal)
        .ok_or_else(|| bad("invalid major:minor"))?;
    let mount_point_bytes = unescape(fields[4]);
    Ok(MountEntry {
        mount_id: id(fields[0])?,
        parent_id: id(fields[1])?,
        dev,
        root: decode(fields[3]),
        mount_point: field_of(mount_point_bytes.clone()),
        mount_point_bytes,
        optional: fields[6..sep]
            .iter()
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect(),
        fs_type: fs_type.text,
        source: decode(fields[sep + 2]),
        overlay,
    })
}

/// The directories an overlay's super options name. An option this does
/// not know is skipped; so is one without a `=`.
fn overlay_dirs(opts: &str) -> Vec<(OverlayOption, Field)> {
    let mut out = Vec::new();
    for opt in opts.split(',') {
        let Some((key, value)) = opt.split_once('=') else {
            continue;
        };
        match key {
            "upperdir" => out.push((OverlayOption::Upperdir, decode_octal(value))),
            "workdir" => out.push((OverlayOption::Workdir, decode_octal(value))),
            "lowerdir" => out.extend(
                lower_layers(value)
                    .into_iter()
                    .map(|f| (OverlayOption::Lowerdir, f)),
            ),
            "lowerdir+" => out.push((OverlayOption::Lowerdir, decode_octal(value))),
            "datadir+" => out.push((OverlayOption::Datadir, decode_octal(value))),
            _ => {}
        }
    }
    out
}

/// `lowerdir=`'s layers, separated by `:` (`::` before data-only layers).
/// A kernel that escapes a `:` inside a layer writes `\072`, which this raw
/// split never cuts; one that prints the string the overlay was mounted with
/// shows overlay's own escape `\:` as `\134:`, and such a layer is joined
/// back together here.
fn lower_layers(value: &str) -> Vec<Field> {
    let mut out: Vec<Field> = Vec::new();
    let mut escaped = false;
    for seg in value.split(':') {
        let f = decode_octal(seg);
        let last = match out.last_mut() {
            Some(last) if escaped => {
                last.text.push(':');
                last.text.push_str(&f.text);
                last.exact &= f.exact;
                last
            }
            _ if seg.is_empty() => continue,
            _ => {
                out.push(f);
                let Some(last) = out.last_mut() else {
                    continue;
                };
                last
            }
        };
        escaped = last.text.ends_with('\\');
        if escaped {
            last.text.pop();
        }
    }
    // A trailing `\` escapes nothing: it is the layer's own.
    if escaped && let Some(last) = out.last_mut() {
        last.text.push('\\');
    }
    out
}

/// Parse a whole table. An empty row is skipped; any other row that does
/// not parse fails the whole table (a skipped row could be a holder's mount).
///
/// # Errors
///
/// [`OutputError`] for bytes that are not UTF-8 or the first bad row. A
/// table with a raw non-UTF-8 name fails whole: every consumer of this
/// parser places or compares mount points as text, and fails closed.
pub fn parse(bytes: &[u8]) -> Result<Vec<MountEntry>, OutputError> {
    if std::str::from_utf8(bytes).is_err() {
        return Err(OutputError::new(
            "mountinfo",
            "the table is not UTF-8".to_string(),
        ));
    }
    parse_bytes(bytes)
}

/// [`parse`] for a reader that compares mount points as bytes
/// ([`MountEntry::mount_point_bytes`]) and never acts on an inexact
/// [`Field`]: `storage.identify` alone. The kernel escapes every byte that
/// could break a row (space, tab, newline, backslash) and nothing else, so a
/// name that is not UTF-8 is raw in the table; here its row still parses,
/// with that field inexact. Rows are split as bytes the way `str::lines()`
/// splits text (one `\n`, optionally after one `\r`).
///
/// # Errors
///
/// [`OutputError`] for the first bad row.
pub fn parse_bytes(bytes: &[u8]) -> Result<Vec<MountEntry>, OutputError> {
    bytes
        .split_inclusive(|b| *b == b'\n')
        .map(crate::line::strip_line_ending_bytes)
        .filter(|l| !l.is_empty())
        .map(parse_row)
        .collect()
}

/// `path` is `dir` or beneath it, component-wise: `/pool/app-2` is not
/// beneath `/pool/app`. Both are plain absolute paths as the kernel prints
/// a mount point (no `//`, no trailing `/`, no `.` or `..`).
pub fn path_at_or_below(path: &str, dir: &str) -> bool {
    dir == "/"
        || path
            .strip_prefix(dir)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// For each row, whether another mount covers it: a mount on the same mount
/// point, or on a directory above it, that is not one of the row's own
/// ancestors (by parent id). A path lookup of the row's mount point crosses
/// into that mount and never reaches the row. Errs towards "covered": a
/// covered mount's path is never handed to the kernel.
pub fn covered_flags(entries: &[MountEntry]) -> Vec<bool> {
    let by_id: HashMap<u64, usize> = entries
        .iter()
        .enumerate()
        .map(|(i, e)| (e.mount_id, i))
        .collect();
    (0..entries.len())
        .map(|i| {
            let mut ancestors = BTreeSet::from([i]);
            let mut at = i;
            for _ in 0..entries.len() {
                match by_id.get(&entries[at].parent_id) {
                    Some(&p) if ancestors.insert(p) => at = p,
                    _ => break,
                }
            }
            let point = &entries[i].mount_point.text;
            entries.iter().enumerate().any(|(j, e)| {
                !ancestors.contains(&j) && path_at_or_below(point, &e.mount_point.text)
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rows in the shape of a real Ubuntu 24.04 ZFS node's
    /// `/proc/self/mountinfo`, including a dataset and a mount point with a
    /// space (`\040`), a snapshot automount, and a docker bind.
    const FIXTURE: &str = "\
22 1 0:21 / / rw,relatime shared:1 - zfs rpool/ROOT/ubuntu rw,xattr,noacl,casesensitive
23 22 0:22 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw
24 22 0:5 / /dev rw,nosuid,relatime shared:2 - devtmpfs udev rw,size=8138028k,nr_inodes=2034507,mode=755,inode64
120 22 0:52 / /pool1 rw,noatime shared:60 - zfs pool1 rw,xattr,posixacl,casesensitive
121 120 0:53 / /pool1/docker rw,noatime shared:61 - zfs pool1/docker rw,xattr,posixacl,casesensitive
122 121 0:54 / /pool1/docker/my\\040app rw,noatime shared:62 - zfs pool1/docker/my\\040app rw,xattr,posixacl,casesensitive
130 122 0:60 / /pool1/docker/my\\040app/.zfs/snapshot/pre-x-20260101T000000 ro,relatime shared:70 - zfs pool1/docker/my\\040app@pre-x-20260101T000000 ro,xattr
140 22 0:70 / /mnt/btr rw,relatime shared:80 - btrfs /dev/sdb1 rw,space_cache=v2,subvolid=5,subvol=/
";

    #[test]
    fn rows_decode_escapes_and_fields() {
        let t = parse(FIXTURE.as_bytes()).unwrap();
        assert_eq!(t.len(), 8);
        let app = &t[5];
        assert_eq!(app.mount_id, 122);
        assert_eq!(app.parent_id, 121);
        assert_eq!(
            app.dev,
            DevId {
                major: 0,
                minor: 54
            }
        );
        assert_eq!(app.mount_point.text, "/pool1/docker/my app");
        assert_eq!(app.source.text, "pool1/docker/my app");
        assert!(app.is_zfs_of("pool1/docker/my app"));
        assert!(t[6].is_zfs_within("pool1/docker/my app"));
        assert!(!t[6].is_zfs_of("pool1/docker/my app"));
        assert!(t[4].is_zfs_within("pool1/docker"));
        assert!(!t[4].is_zfs_within("pool1/dock"));
        assert_eq!(app.optional, ["shared:62"]);
        assert_eq!(t[7].fs_type, "btrfs");
        assert_eq!(t[7].dev.to_string(), "0:70");
    }

    #[test]
    fn a_name_with_spaces_cannot_shift_fields() {
        // A literal ` - ` cannot appear inside a field: the kernel escapes
        // the spaces. An optional field `-` before field 7 is not taken as
        // the separator.
        let e = parse_line("1 0 0:1 / /a\\040-\\040b rw - zfs t/a\\040-\\040b rw").unwrap();
        assert_eq!(e.mount_point.text, "/a - b");
        assert_eq!(e.source.text, "t/a - b");
    }

    #[test]
    fn the_last_field_is_not_trimmed_and_bad_rows_fail() {
        let e = parse_line("1 0 0:1 / /x rw - zfs t/x rw ").unwrap();
        assert_eq!(e.source.text, "t/x");
        for bad in [
            "1 0 0:1 / /x rw zfs t/x rw",
            "x 0 0:1 / /x rw - zfs t/x rw",
            "1 0 01 / /x rw - zfs t/x rw",
            "1 0 0:1 / /x rw -",
            "1 0 0:1 / /x rw - zfs",
            "-1 0 0:1 / /x rw - zfs t/x rw",
        ] {
            assert!(parse_line(bad).is_err(), "{bad:?}");
        }
        assert!(parse(b"\xff").is_err());
        // A CRLF row: the `\r` is the line ending, not data.
        assert_eq!(
            parse(b"1 0 0:1 / /x rw - zfs t/x rw\r\n").unwrap()[0]
                .source
                .text,
            "t/x"
        );
    }

    #[test]
    fn escapes_round_trip_and_odd_backslashes_survive() {
        let f = decode_octal("a\\040b\\011c\\012d\\134e\\x\\04");
        assert_eq!(f.text, "a b\tc\nd\\e\\x\\04");
        assert!(f.exact);
        assert_eq!(encode_octal("a b\tc\nd\\e"), "a\\040b\\011c\\012d\\134e");
        let lossy = decode_octal("\\377");
        assert!(!lossy.exact);
    }

    /// A name that is not UTF-8 is raw in the table (the kernel escapes only
    /// a space, tab, newline and backslash): [`parse`] refuses the table;
    /// [`parse_bytes`] parses the row, marks its text inexact and keeps the
    /// bytes.
    #[test]
    fn a_raw_non_utf8_mount_point_parses_with_its_bytes() {
        let table = b"1 0 0:1 / / rw shared:1 - ext4 /dev/sda1 rw\n\
                      2 1 0:52 / /pool/caf\xe9\\040x rw shared:2 - zfs pool/app rw\r\n";
        assert!(parse(table).is_err(), "the strict parser fails closed");
        let rows = parse_bytes(table).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].mount_point_bytes, b"/pool/caf\xe9 x");
        assert!(!rows[1].mount_point.exact);
        assert_eq!(rows[1].source.text, "pool/app");
        assert!(rows[1].source.exact);
        assert_eq!(rows[0].mount_point_bytes, b"/");
    }

    #[test]
    fn dev_t_round_trip() {
        // makedev(0, 54) and makedev(259, 3).
        assert_eq!(
            DevId::from_dev_t(54),
            DevId {
                major: 0,
                minor: 54
            }
        );
        assert_eq!(
            DevId::from_dev_t((259 << 8) | 3),
            DevId {
                major: 259,
                minor: 3
            }
        );
    }

    fn dirs(e: &MountEntry) -> Vec<(OverlayOption, &str)> {
        e.overlay
            .iter()
            .map(|(o, f)| (*o, f.text.as_str()))
            .collect()
    }

    #[test]
    fn overlay_super_options_name_its_directories() {
        use OverlayOption::{Datadir, Lowerdir, Upperdir, Workdir};
        // A path with a space, a comma and an `=` (each escaped), and a
        // lowerdir list with a data-only layer after `::`.
        let e = parse_line(
            "90 22 0:91 / /srv/merged rw,relatime shared:5 - overlay overlay \
             rw,lowerdir=/l/a:/l/b\\072c::/l/data,upperdir=/pool/app/my\\040up\\054x\\075y,\
             workdir=/pool/app/work,uuid=on",
        )
        .unwrap();
        assert_eq!(
            dirs(&e),
            [
                (Lowerdir, "/l/a"),
                (Lowerdir, "/l/b:c"),
                (Lowerdir, "/l/data"),
                (Upperdir, "/pool/app/my up,x=y"),
                (Workdir, "/pool/app/work"),
            ]
        );
        // Overlay's own `\:` escape, as a kernel printing the mount string
        // shows it (`\134:`); the `+` forms; a trailing backslash kept.
        let e = parse_line(
            "1 0 0:2 / /m rw - overlay none rw,lowerdir=/a\\134:b:/c\\134,lowerdir+=/d,datadir+=/e",
        )
        .unwrap();
        assert_eq!(
            dirs(&e),
            [
                (Lowerdir, "/a:b"),
                (Lowerdir, "/c\\"),
                (Lowerdir, "/d"),
                (Datadir, "/e")
            ]
        );
        // No super options at all, and options with no directory.
        assert!(
            parse_line("1 0 0:2 / /m rw - overlay none")
                .unwrap()
                .overlay
                .is_empty()
        );
        assert!(
            parse_line("1 0 0:2 / /m rw - overlay none rw,xino=off")
                .unwrap()
                .overlay
                .is_empty()
        );
        // Another filesystem's options are not read as an overlay's.
        assert!(
            parse_line("1 0 0:2 / /m rw - tmpfs none rw,upperdir=/x")
                .unwrap()
                .overlay
                .is_empty()
        );
        // The CRLF rule holds for the last field: the `\r` is not data.
        let t = parse(b"1 0 0:2 / /m rw - overlay none rw,upperdir=/u\r\n").unwrap();
        assert_eq!(dirs(&t[0]), [(Upperdir, "/u")]);
    }

    #[test]
    fn path_containment_is_component_wise() {
        assert!(path_at_or_below("/pool/app", "/pool/app"));
        assert!(path_at_or_below("/pool/app/up", "/pool/app"));
        assert!(!path_at_or_below("/pool/app-2/up", "/pool/app"));
        assert!(path_at_or_below("/anything", "/"));
    }

    #[test]
    fn covered_is_a_mount_on_or_above_that_is_not_an_ancestor() {
        let t = parse(
            b"1 0 0:1 / / rw - zfs r rw
2 1 0:2 / /a rw - zfs r/a rw
3 2 0:3 / /a/b rw - zfs r/a/b rw
4 1 0:4 / /a rw - tmpfs t rw
",
        )
        .unwrap();
        // Two mounts on /a cover each other (erring towards covered); /a/b
        // is covered by the second /a, which is not its ancestor. / is an
        // ancestor of everything, so covers nothing.
        assert_eq!(covered_flags(&t), [false, true, true, true]);
    }
}
