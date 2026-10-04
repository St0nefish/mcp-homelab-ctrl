//! `/proc/<pid>/mountinfo` parsing, and the device identity of a ZFS dataset.
//!
//! Two consumers need the same facts about a dataset's mounts: the NFSv4
//! state scan ([`crate::fs::nfsd`]), which matches nfsd's `superblock:` field
//! against the dataset's device number, and the mount-namespace holder scan
//! ([`crate::fs::holders`]), which asks which namespaces still carry a mount of
//! the dataset and whether that mount looks like a copy that propagation will
//! remove (see [`MountEntry::follows_a_master`]: a hint, not a guarantee).
//!
//! # Format
//!
//! `proc(5)`: one mount per line, single-space separated fields —
//!
//! ```text
//! 36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - zfs tank/app rw,xattr
//! (1)(2) (3)  (4)   (5)      (6)      (7)   (8) (9)   (10)     (11)
//! ```
//!
//! Field 3 is `major:minor` in **decimal**. Fields 7… are zero or more
//! optional tags (`shared:N`, `master:N`, `propagate_from:N`, `unbindable`)
//! ended by a lone `-`. The kernel escapes space, tab, newline and backslash in
//! the path fields as three-digit octal (`\040`, `\011`, `\012`, `\134`), so a
//! split on `' '` is a split on fields, never inside one; the escapes are
//! decoded after the split.
//!
//! Rows are taken from [`str::lines`] and nothing else (see [`crate::line`]):
//! a malformed row is a [`FsError::Parse`], never skipped, because a dropped
//! row here is a mount the destroy preflight would not know about.

use std::fmt;

use serde::Serialize;

use crate::fs::error::FsError;

/// A device number as `major:minor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DevId {
    pub major: u32,
    pub minor: u32,
}

impl DevId {
    /// Parse mountinfo's decimal `major:minor` field.
    ///
    /// # Errors
    /// [`FsError::Parse`] unless the value is two decimal integers joined by
    /// one `:`.
    pub fn parse_decimal(s: &str) -> Result<Self, FsError> {
        let parse = |part: &str| {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(FsError::Parse(format!(
                    "invalid device number {s:?}: expected decimal major:minor"
                )));
            }
            part.parse::<u32>()
                .map_err(|e| FsError::Parse(format!("invalid device number {s:?}: {e}")))
        };
        let (major, minor) = s
            .split_once(':')
            .ok_or_else(|| FsError::Parse(format!("invalid device number {s:?}: missing ':'")))?;
        Ok(Self {
            major: parse(major)?,
            minor: parse(minor)?,
        })
    }

    /// Decode a userspace `dev_t` (glibc `major`/`minor`), which is what
    /// `stat --printf '%d'` prints as `st_dev`.
    pub fn from_dev_t(dev: u64) -> Self {
        let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
        let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
        Self {
            major: major as u32,
            minor: minor as u32,
        }
    }
}

impl fmt::Display for DevId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.major, self.minor)
    }
}

impl Serialize for DevId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// One parsed mountinfo row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub mount_id: u64,
    pub parent_id: u64,
    pub dev: DevId,
    /// Field 4, decoded: the root of the mount within its filesystem.
    pub root: String,
    /// Field 5, decoded.
    pub mount_point: String,
    /// The optional tags between the mount options and the `-` separator.
    pub optional: Vec<String>,
    pub fstype: String,
    /// The mount source, decoded. For a ZFS mount this is the dataset (or
    /// `dataset@snapshot`) name.
    pub source: String,
}

impl MountEntry {
    /// Is this mount tagged `master:N`, a slave of a peer group?
    ///
    /// A tagged mount is usually removed together with the master's copy, but
    /// the kernel decides that by the unmounted mount's **parent** and its
    /// mountpoint, never by this tag: a slave bind of the dataset itself is
    /// tagged and survives the host's unmount, and so does a copy that has a
    /// submount of its own. Conversely a copy under a shared parent can be
    /// untagged and still go. So the tag is a hint for the preflight only; what
    /// is still mounted after the unmount is read again and decides.
    pub fn follows_a_master(&self) -> bool {
        self.optional.iter().any(|t| t.starts_with("master:"))
    }

    /// Is this a ZFS mount of `dataset`, one of its descendants, or one of
    /// their snapshots?
    pub fn is_zfs_mount_within(&self, dataset: &str) -> bool {
        self.fstype == "zfs" && source_within(&self.source, dataset)
    }
}

/// Is `source` the dataset `dataset`, a descendant (`dataset/...`), or a
/// snapshot of either (`dataset@...`, `dataset/child@...`)?
///
/// Component-wise: `tank/app2` is not within `tank/app`.
pub fn source_within(source: &str, dataset: &str) -> bool {
    match source.strip_prefix(dataset) {
        Some(rest) => rest.is_empty() || rest.starts_with('/') || rest.starts_with('@'),
        None => false,
    }
}

/// Decode mountinfo's three-digit octal escapes (`\040` → space). A
/// backslash not followed by three octal digits is kept as is.
pub fn decode_octal_escapes(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..=i + 3]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let value = (u32::from(bytes[i + 1] - b'0') << 6)
                | (u32::from(bytes[i + 2] - b'0') << 3)
                | u32::from(bytes[i + 3] - b'0');
            if let Ok(byte) = u8::try_from(value) {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Encode `s` the way the kernel writes a mountinfo path field: space, tab,
/// newline and backslash become three-digit octal escapes (`\040`, `\011`,
/// `\012`, `\134`). The inverse of [`decode_octal_escapes`]; use it to build a
/// needle for a text search over the raw file, where a name appears in this
/// form (`tank/my app` is written `tank/my\040app`).
pub fn encode_octal_escapes(s: &str) -> String {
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

/// Parse one mountinfo row by field.
///
/// # Errors
/// [`FsError::Parse`] for a row with too few fields, no `-` separator, or a
/// non-numeric id / device field.
pub fn parse_mountinfo_line(line: &str) -> Result<MountEntry, FsError> {
    let bad = |why: &str| FsError::Parse(format!("unexpected mountinfo row {line:?}: {why}"));
    let fields: Vec<&str> = line.split(' ').collect();
    let sep = fields
        .iter()
        .position(|f| *f == "-")
        .ok_or_else(|| bad("no ' - ' separator"))?;
    if sep < 6 {
        return Err(bad("fewer than six fields before the separator"));
    }
    if fields.len() < sep + 3 {
        return Err(bad("fewer than two fields after the separator"));
    }
    let id = |s: &str| s.parse::<u64>().map_err(|_| bad("non-numeric mount id"));
    Ok(MountEntry {
        mount_id: id(fields[0])?,
        parent_id: id(fields[1])?,
        dev: DevId::parse_decimal(fields[2])?,
        root: decode_octal_escapes(fields[3]),
        mount_point: decode_octal_escapes(fields[4]),
        optional: fields[6..sep].iter().map(|s| s.to_string()).collect(),
        fstype: decode_octal_escapes(fields[sep + 1]),
        source: decode_octal_escapes(fields[sep + 2]),
    })
}

/// Parse a whole mountinfo file. Empty rows are skipped; any other row that
/// does not parse fails the whole parse.
///
/// # Errors
/// [`FsError::Parse`] on the first malformed row.
pub fn parse_mountinfo(text: &str) -> Result<Vec<MountEntry>, FsError> {
    text.lines()
        .filter(|l| !l.is_empty())
        .map(parse_mountinfo_line)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROW: &str =
        "36 35 0:217 / /tank/my\\040app rw,noatime shared:12 - zfs tank/my\\040app rw,xattr";

    #[test]
    fn parses_by_field_and_decodes_escapes() {
        let e = parse_mountinfo_line(ROW).unwrap();
        assert_eq!(e.mount_id, 36);
        assert_eq!(e.parent_id, 35);
        assert_eq!(
            e.dev,
            DevId {
                major: 0,
                minor: 217
            }
        );
        assert_eq!(e.mount_point, "/tank/my app");
        assert_eq!(e.source, "tank/my app");
        assert_eq!(e.fstype, "zfs");
        assert_eq!(e.optional, vec!["shared:12".to_string()]);
        assert!(!e.follows_a_master());
    }

    #[test]
    fn no_optional_fields_and_master_tags() {
        let e = parse_mountinfo_line("1 2 0:5 / /data rw - zfs tank/app rw").unwrap();
        assert!(e.optional.is_empty());
        let e = parse_mountinfo_line("1 2 0:5 / /data rw master:7 - zfs tank/app rw").unwrap();
        assert!(e.follows_a_master());
    }

    #[test]
    fn malformed_rows_are_errors_not_skips() {
        for bad in [
            "garbage",
            "1 2 0:5 / /data rw zfs tank/app rw",
            "x 2 0:5 / /data rw - zfs tank/app rw",
            "1 2 5 / /data rw - zfs tank/app rw",
            "1 2 0:5 / /data rw -",
        ] {
            assert!(
                matches!(parse_mountinfo_line(bad), Err(FsError::Parse(_))),
                "{bad:?}"
            );
        }
        assert!(parse_mountinfo(&format!("{ROW}\nbroken\n")).is_err());
    }

    #[test]
    fn a_carriage_return_is_data_not_a_line_ending() {
        // `lines()` strips one `\r\n`; a stray `\r` before it stays in the
        // last field, where it belongs.
        let entries = parse_mountinfo("1 2 0:5 / /d rw - zfs tank/app rw\r\r\n").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].source, "tank/app");
    }

    #[test]
    fn source_within_is_component_wise() {
        assert!(source_within("tank/app", "tank/app"));
        assert!(source_within("tank/app/db", "tank/app"));
        assert!(source_within("tank/app@snap", "tank/app"));
        assert!(source_within("tank/app/db@snap", "tank/app"));
        assert!(!source_within("tank/app2", "tank/app"));
        assert!(!source_within("tank", "tank/app"));
    }

    /// glibc's `makedev`, the inverse of [`DevId::from_dev_t`].
    fn to_dev_t(d: DevId) -> u64 {
        let major = u64::from(d.major);
        let minor = u64::from(d.minor);
        ((major & 0xfff) << 8) | ((major & !0xfff) << 32) | (minor & 0xff) | ((minor & !0xff) << 12)
    }

    #[test]
    fn dev_t_round_trips_with_glibc_encoding() {
        let d = DevId {
            major: 0,
            minor: 217,
        };
        assert_eq!(to_dev_t(d), 217);
        assert_eq!(DevId::from_dev_t(217), d);
        let big = DevId {
            major: 259,
            minor: 70000,
        };
        assert_eq!(DevId::from_dev_t(to_dev_t(big)), big);
        // 8:1 (sda1) is 2049 in glibc's encoding.
        assert_eq!(DevId::from_dev_t(2049), DevId { major: 8, minor: 1 });
    }

    #[test]
    fn decode_leaves_a_lone_backslash() {
        assert_eq!(decode_octal_escapes("a\\b"), "a\\b");
        assert_eq!(decode_octal_escapes("a\\134b"), "a\\b");
        assert_eq!(decode_octal_escapes("tab\\011x"), "tab\tx");
    }

    #[test]
    fn encode_is_what_the_file_contains_and_decode_inverts_it() {
        assert_eq!(encode_octal_escapes("tank/my app"), "tank/my\\040app");
        assert_eq!(encode_octal_escapes("tank/app"), "tank/app");
        assert_eq!(encode_octal_escapes("a\tb\nc\\d"), "a\\011b\\012c\\134d");
        for name in ["tank/my app", "a b  c", "tab\there", "back\\slash", "plain"] {
            assert_eq!(decode_octal_escapes(&encode_octal_escapes(name)), name);
        }
        // The encoded form is what a grep over the raw row has to look for.
        assert!(ROW.contains(&encode_octal_escapes("tank/my app")));
        assert!(!ROW.contains("tank/my app"));
    }
}
