//! Parsers of `btrfs` command output (§11.7).
//!
//! The rules (CLAUDE.md, "Whitespace Belongs To The Data"):
//!
//! - The output is split into rows once, by [`rows`], which removes exactly
//!   one line ending per row ([`crate::line`]). A parse function receives a
//!   row and strips nothing from its end: the last field of a row runs to
//!   end-of-line, so trailing whitespace is part of it.
//! - Leading whitespace is structure here (btrfs indents the fields of a
//!   block with a tab), and the padding between a `Key:` and its value is
//!   structure too, so those two are skipped. A value's trailing bytes are
//!   never touched.
//! - Numbers come from `--raw` output and are plain unsigned integers. A
//!   field that is not one is absent, never zero.
//! - Output that cannot be read is an error, not a shorter answer: a missing
//!   row is a wrong answer that looks right.

use crate::line::strip_line_ending_bytes;
use crate::proto::btrfs_ops::{
    BtrfsDevice, BtrfsFilesystem, BtrfsSubvolume, BtrfsSubvolumeInfo, BtrfsUsageResult,
};

/// Why output could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("btrfs {command} output is not valid UTF-8")]
    NotUtf8 { command: &'static str },
    #[error("btrfs {command} output row {row} is not in the expected format")]
    Row { command: &'static str, row: usize },
    #[error("btrfs {command} output has no {what}")]
    Missing {
        command: &'static str,
        what: &'static str,
    },
}

/// The rows of `output`: the `str::lines()` rule over bytes, so a row that
/// is not UTF-8 is one `Err` instead of poisoning its neighbours.
pub fn rows(output: &[u8]) -> impl Iterator<Item = Result<&str, ()>> {
    output
        .split_inclusive(|b| *b == b'\n')
        .map(|row| std::str::from_utf8(strip_line_ending_bytes(row)).map_err(|_| ()))
}

/// [`rows`], refusing the whole output when any row is not UTF-8.
fn utf8_rows<'a>(output: &'a [u8], command: &'static str) -> Result<Vec<&'a str>, ParseError> {
    rows(output)
        .map(|r| r.map_err(|()| ParseError::NotUtf8 { command }))
        .collect()
}

/// Leading indentation only.
fn indent_stripped(row: &str) -> &str {
    row.trim_start_matches([' ', '\t'])
}

fn uint(token: &str) -> Option<u64> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse().ok()
}

/// A UUID as btrfs prints one: hex digits and dashes.
fn is_uuid(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

fn token_after<'a>(tokens: &[&'a str], key: &str) -> Option<&'a str> {
    let i = tokens.iter().position(|t| *t == key)?;
    tokens.get(i + 1).copied()
}

// ---------------------------------------------------------------------------
// filesystem show --raw
// ---------------------------------------------------------------------------

const FS_SHOW: &str = "filesystem show";

/// `btrfs filesystem show --raw`.
///
/// ```text
/// Label: 'pool'  uuid: 3a4b…
/// <TAB>Total devices 2 FS bytes used 1234
/// <TAB>devid    1 size 1000204886016 used 2000000 path /dev/sda1
/// ```
///
/// A row that is none of `Label:`, `Total devices` or `devid` (a `warning,
/// device 2 is missing`, `*** Some devices missing`, a blank separator) is
/// skipped; those carry no fields. A `devid` row that cannot be read, or a
/// device row before any `Label:`, is an error.
pub fn filesystem_show(output: &[u8]) -> Result<Vec<BtrfsFilesystem>, ParseError> {
    let mut out: Vec<BtrfsFilesystem> = Vec::new();
    for (n, row) in utf8_rows(output, FS_SHOW)?.into_iter().enumerate() {
        let bad = || ParseError::Row {
            command: FS_SHOW,
            row: n + 1,
        };
        if let Some(rest) = row.strip_prefix("Label: ") {
            // The UUID is the last field; the label is arbitrary text that may
            // itself hold the marker, so split at the last one.
            let (label, uuid) = rest.rsplit_once("  uuid: ").ok_or_else(bad)?;
            if !is_uuid(uuid) {
                return Err(bad());
            }
            let label = if label == "none" {
                None
            } else {
                // `'<label>'`: exactly one quote each side.
                let inner = label
                    .strip_prefix('\'')
                    .and_then(|l| l.strip_suffix('\''))
                    .ok_or_else(bad)?;
                Some(inner.to_string())
            };
            out.push(BtrfsFilesystem {
                label,
                uuid: uuid.to_string(),
                total_devices: None,
                bytes_used: None,
                devices: Vec::new(),
            });
            continue;
        }
        let line = indent_stripped(row);
        if line.starts_with("Total devices") {
            let fs = out.last_mut().ok_or_else(bad)?;
            let tokens: Vec<&str> = line.split_whitespace().collect();
            fs.total_devices = token_after(&tokens, "devices").and_then(uint);
            fs.bytes_used = tokens
                .iter()
                .rposition(|t| *t == "used")
                .and_then(|i| tokens.get(i + 1))
                .and_then(|t| uint(t));
        } else if line.starts_with("devid") {
            let fs = out.last_mut().ok_or_else(bad)?;
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let (Some(devid), Some(size), Some(used), Some(path_at)) = (
                tokens.get(1).and_then(|t| uint(t)),
                token_after(&tokens, "size").and_then(uint),
                token_after(&tokens, "used").and_then(uint),
                tokens.iter().position(|t| *t == "path"),
            ) else {
                return Err(bad());
            };
            let path = tokens.get(path_at + 1).ok_or_else(bad)?;
            fs.devices.push(BtrfsDevice {
                devid,
                size,
                used,
                path: (*path).to_string(),
                missing: tokens
                    .get(path_at + 2..)
                    .is_some_and(|t| t.contains(&"MISSING")),
            });
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// filesystem usage --raw
// ---------------------------------------------------------------------------

const FS_USAGE: &str = "filesystem usage";

/// The `Overall:` section of `btrfs filesystem usage --raw`: indented
/// `Key:<TAB>value` rows up to the first blank row. The per-profile
/// breakdown after it is not read.
pub fn filesystem_usage(output: &[u8]) -> Result<BtrfsUsageResult, ParseError> {
    let mut r = BtrfsUsageResult::default();
    let mut in_overall = false;
    for row in utf8_rows(output, FS_USAGE)? {
        if row.is_empty() {
            if in_overall {
                break;
            }
            continue;
        }
        if row == "Overall:" {
            in_overall = true;
            continue;
        }
        if !in_overall {
            continue;
        }
        let Some((key, value)) = indent_stripped(row).split_once(':') else {
            continue;
        };
        // The number is the first token; `Free (estimated)` is followed by
        // `(min: N)`, which is another field's business.
        let first = value.split_whitespace().next().and_then(uint);
        let slot = match key {
            "Device size" => &mut r.device_size,
            "Used" => &mut r.used,
            "Free (estimated)" => &mut r.free_estimated,
            _ => continue,
        };
        // First occurrence wins; a repeated key is not a different answer.
        if slot.is_none() {
            *slot = first;
        }
    }
    if !in_overall {
        return Err(ParseError::Missing {
            command: FS_USAGE,
            what: "`Overall:` section",
        });
    }
    Ok(r)
}

// ---------------------------------------------------------------------------
// subvolume list
// ---------------------------------------------------------------------------

const SV_LIST: &str = "subvolume list";

/// One row of `btrfs subvolume list`.
///
/// Without `-a`, btrfs-progs prints the listed subvolume and its ancestors
/// with paths from the filesystem's top level, and every subvolume below it
/// with a path already relative to it, always (checked against a real
/// btrfs-progs, including a descendant at `hl/web/hl/web/foo` under `hl/web`, which
/// prints as `hl/web/foo`). With `-a`, ancestors carry `<FS_TREE>/` (removed by
/// [`list_row`]) and descendants are top-level paths. Which rows lie below a
/// subvolume is decided by id, with [`descendants`], never by the path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRow {
    pub id: u64,
    pub generation: u64,
    /// The id of the subvolume this one lies in (`top level`).
    pub top_level: u64,
    pub path: String,
}

/// `ID <n> gen <n> top level <n> path <path>`. The path is the last field
/// and runs to end-of-line, so it is taken verbatim, including a trailing
/// space and a path that itself contains ` path `. One leading `<FS_TREE>/`
/// (printed by `-a`) is removed.
pub fn list_row(row: &str) -> Option<ListRow> {
    let rest = row.strip_prefix("ID ")?;
    let (id, rest) = rest.split_once(" gen ")?;
    let (generation, rest) = rest.split_once(" top level ")?;
    let (top_level, path) = rest.split_once(" path ")?;
    let path = path.strip_prefix("<FS_TREE>/").unwrap_or(path);
    if path.is_empty() {
        return None;
    }
    Some(ListRow {
        id: uint(id)?,
        generation: uint(generation)?,
        top_level: uint(top_level)?,
        path: path.to_string(),
    })
}

/// The rows of `rows` that lie below the subvolume `own_id`, at any depth,
/// each with its path relative to that subvolume.
///
/// Membership is by id: the transitive closure of the rows whose `top level`
/// is `own_id`, so the subvolume itself, its ancestors and its siblings (which
/// the listing also prints, with top-level paths) are never included. The
/// listing is made without `-a`, where a descendant's path is already
/// relative to the subvolume (see [`ListRow`]); it is not stripped again.
pub fn descendants(rows: &[ListRow], own_id: u64) -> Vec<&ListRow> {
    let mut below: std::collections::HashSet<u64> = std::collections::HashSet::new();
    loop {
        let before = below.len();
        for r in rows {
            if r.id != own_id && (r.top_level == own_id || below.contains(&r.top_level)) {
                below.insert(r.id);
            }
        }
        if below.len() == before {
            break;
        }
    }
    rows.iter().filter(|r| below.contains(&r.id)).collect()
}

/// The rows of `btrfs subvolume list`. A blank row is skipped. A row that is
/// not UTF-8 is counted in the second element (it cannot be carried and is
/// never mangled into another name). Any other row that is not a subvolume
/// row is an error: dropping it would be a wrong, complete-looking list.
pub fn subvolume_list(output: &[u8]) -> Result<(Vec<ListRow>, usize), ParseError> {
    let mut out = Vec::new();
    let mut unreadable = 0;
    for (n, row) in rows(output).enumerate() {
        match row {
            Err(()) => unreadable += 1,
            Ok("") => {}
            Ok(row) => out.push(list_row(row).ok_or(ParseError::Row {
                command: SV_LIST,
                row: n + 1,
            })?),
        }
    }
    Ok((out, unreadable))
}

/// A listed row below a mount, as the op returns it.
pub fn to_subvolume(row: &ListRow, rel_path: String) -> BtrfsSubvolume {
    BtrfsSubvolume {
        id: row.id,
        generation: row.generation,
        top_level: row.top_level,
        rel_path,
    }
}

// ---------------------------------------------------------------------------
// subvolume show
// ---------------------------------------------------------------------------

const SV_SHOW: &str = "subvolume show";

/// What `btrfs subvolume show` printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// The first row: the subvolume's path from the filesystem's top level,
    /// with one leading `/` removed. Empty for the top level itself (`/`).
    pub fs_path: String,
    pub info: BtrfsSubvolumeInfo,
}

/// `btrfs subvolume show`: a path row, then one-tab-indented `Key:<TAB>value`
/// rows. Reading stops at `Snapshot(s):`, whose entries (paths) follow, so a
/// snapshot called `UUID: x` is never read as a field. `-` is btrfs's "none".
pub fn subvolume_show(output: &[u8]) -> Result<Shown, ParseError> {
    let all = utf8_rows(output, SV_SHOW)?;
    let (first, fields) = all.split_first().ok_or(ParseError::Missing {
        command: SV_SHOW,
        what: "path row",
    })?;
    let fs_path = first.strip_prefix('/').unwrap_or(first).to_string();

    let mut uuid: Option<&str> = None;
    let mut info = BtrfsSubvolumeInfo {
        uuid: String::new(),
        name: None,
        parent_uuid: None,
        received_uuid: None,
        creation_time: None,
        subvolume_id: None,
        generation: None,
        parent_id: None,
        top_level_id: None,
        flags: None,
    };
    for row in fields {
        // A field row is indented by exactly one tab.
        let Some(line) = row.strip_prefix('\t') else {
            continue;
        };
        if line.starts_with(['\t', ' ']) {
            continue;
        }
        if line.starts_with("Snapshot(s):") {
            break;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        // Padding after the colon is structure; the value's end is data.
        let value = value.trim_start_matches([' ', '\t']);
        let text = (!value.is_empty() && value != "-").then(|| value.to_string());
        match key {
            "UUID" if uuid.is_none() => uuid = Some(value),
            "Name" if info.name.is_none() => info.name = text,
            "Parent UUID" if info.parent_uuid.is_none() => info.parent_uuid = text,
            "Received UUID" if info.received_uuid.is_none() => info.received_uuid = text,
            "Creation time" if info.creation_time.is_none() => info.creation_time = text,
            "Flags" if info.flags.is_none() => info.flags = text,
            "Subvolume ID" if info.subvolume_id.is_none() => info.subvolume_id = uint(value),
            "Generation" if info.generation.is_none() => info.generation = uint(value),
            "Parent ID" if info.parent_id.is_none() => info.parent_id = uint(value),
            "Top level ID" if info.top_level_id.is_none() => info.top_level_id = uint(value),
            _ => {}
        }
    }
    let uuid = uuid.filter(|u| is_uuid(u)).ok_or(ParseError::Missing {
        command: SV_SHOW,
        what: "UUID",
    })?;
    info.uuid = uuid.to_string();
    Ok(Shown { fs_path, info })
}

// ---------------------------------------------------------------------------
// subvolume get-default
// ---------------------------------------------------------------------------

const SV_DEFAULT: &str = "subvolume get-default";

/// The default subvolume's id from `btrfs subvolume get-default`, whose one
/// row is `ID 5 (FS_TREE)` for the top level, or a `subvolume list` row
/// (`ID <n> gen <n> top level <n> path <path>`).
pub fn default_id(output: &[u8]) -> Result<u64, ParseError> {
    let rows = utf8_rows(output, SV_DEFAULT)?;
    let row = rows
        .iter()
        .find(|r| !r.is_empty())
        .ok_or(ParseError::Missing {
            command: SV_DEFAULT,
            what: "ID row",
        })?;
    let bad = ParseError::Row {
        command: SV_DEFAULT,
        row: 1,
    };
    let rest = row.strip_prefix("ID ").ok_or(bad.clone())?;
    let (id, tail) = rest.split_once(' ').ok_or(bad.clone())?;
    if tail != "(FS_TREE)" && list_row(row).is_none() {
        return Err(bad);
    }
    uint(id).ok_or(bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_id_reads_the_top_level_and_a_subvolume_row() {
        assert_eq!(default_id(b"ID 5 (FS_TREE)\n").unwrap(), 5);
        assert_eq!(
            default_id(b"ID 256 gen 1500 top level 5 path @root\n").unwrap(),
            256
        );
        for bad in [&b""[..], b"ID x (FS_TREE)\n", b"ID 5 something\n", b"5\n"] {
            assert!(default_id(bad).is_err(), "{bad:?}");
        }
    }

    // ---- fixtures: the formats of btrfs-progs 6.x ------------------------

    const SHOW_ONE: &str = "\
Label: 'pool'  uuid: 3a4b5c6d-1111-2222-3333-444455556666
\tTotal devices 2 FS bytes used 1099511627776
\tdevid    1 size 4000787030016 used 550000000000 path /dev/sda1
\tdevid    2 size 4000787030016 used 550000000000 path /dev/sdb1

";

    const SHOW_TWO: &str = "\
Label: none  uuid: aaaaaaaa-0000-0000-0000-000000000001
\tTotal devices 1 FS bytes used 311296
\tdevid    1 size 21474836480 used 2181038080 path /dev/vdc

Label: 'it''s  uuid: odd'  uuid: bbbbbbbb-0000-0000-0000-000000000002
\tTotal devices 2 FS bytes used 0
\tdevid    1 size 1000 used 10 path /dev/vdd
\tdevid    2 size 0 used 0 path /dev/vde MISSING
*** Some devices missing

";

    const USAGE: &str = "\
Overall:
    Device size:\t\t 8001574060032
    Device allocated:\t\t 1100000000000
    Device unallocated:\t\t 6901574060032
    Device missing:\t\t\t       0
    Device slack:\t\t\t       0
    Used:\t\t\t 1099511627776
    Free (estimated):\t\t 5300000000000\t(min: 3000000000000)
    Free (statfs, df):\t\t 5300000000001
    Data ratio:\t\t\t        2.00
    Metadata ratio:\t\t        2.00
    Global reserve:\t\t  536870912\t(used: 0)
    Multiple profiles:\t\t      no

Data,RAID1: Size:1099511627776, Used:1099511627776 (100.00%)
   /dev/sda1\t1099511627776
   /dev/sdb1\t1099511627776

Unallocated:
   /dev/sda1\t3000000000000
";

    const LIST: &str = "\
ID 256 gen 1500 top level 5 path @data
ID 258 gen 42 top level 256 path @data/.snapshots/pre-web-20240101T000000
ID 300 gen 99 top level 256 path @data/with space\x20
ID 301 gen 100 top level 256 path @data/a path b
";

    const SUBVOL_SHOW: &str = "\
@data
\tName: \t\t\t@data
\tUUID: \t\t\t1f2e3d4c-aaaa-bbbb-cccc-ddddeeeeffff
\tParent UUID: \t\t-
\tReceived UUID: \t\t-
\tCreation time: \t\t2024-01-01 00:00:00 +0000
\tSubvolume ID: \t\t256
\tGeneration: \t\t1500
\tGen at creation: \t10
\tParent ID: \t\t5
\tTop level ID: \t\t5
\tFlags: \t\t\t-
\tSend transid: \t\t0
\tSend time: \t\t2024-01-01 00:00:00 +0000
\tReceive transid: \t0
\tReceive time: \t\t-
\tSnapshot(s):
\t\t\t\t@data/.snapshots/UUID: deadbeef
\t\t\t\t@data/.snapshots/b
\tQuota group: \t\tn/a
";

    // ---- filesystem show ------------------------------------------------

    #[test]
    fn show_reads_exact_byte_counts() {
        let f = filesystem_show(SHOW_ONE.as_bytes()).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].label.as_deref(), Some("pool"));
        assert_eq!(f[0].uuid, "3a4b5c6d-1111-2222-3333-444455556666");
        assert_eq!(f[0].total_devices, Some(2));
        assert_eq!(f[0].bytes_used, Some(1_099_511_627_776));
        assert_eq!(f[0].devices.len(), 2);
        assert_eq!(f[0].devices[1].devid, 2);
        assert_eq!(f[0].devices[1].size, 4_000_787_030_016);
        assert_eq!(f[0].devices[1].path, "/dev/sdb1");
        assert!(!f[0].devices[1].missing);
    }

    #[test]
    fn show_reads_unlabelled_odd_labelled_and_missing_devices() {
        let f = filesystem_show(SHOW_TWO.as_bytes()).unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].label, None);
        // The label holds the `uuid:` marker and a quote; the last marker is
        // the real one.
        assert_eq!(f[1].label.as_deref(), Some("it''s  uuid: odd"));
        assert_eq!(f[1].uuid, "bbbbbbbb-0000-0000-0000-000000000002");
        assert!(f[1].devices[1].missing);
        assert_eq!(f[1].devices[1].path, "/dev/vde");
        assert_eq!(f[1].bytes_used, Some(0));
    }

    #[test]
    fn show_empty_output_is_no_filesystems() {
        assert!(filesystem_show(b"").unwrap().is_empty());
        assert!(filesystem_show(b"\n\n").unwrap().is_empty());
    }

    #[test]
    fn show_humanised_numbers_are_absent_not_zero() {
        let out = "Label: none  uuid: aa-bb\n\tTotal devices 1 FS bytes used 1.00GiB\n\
                   \tdevid 1 size 1 used 1 path /dev/x\n";
        let f = filesystem_show(out.as_bytes()).unwrap();
        assert_eq!(f[0].total_devices, Some(1));
        assert_eq!(f[0].bytes_used, None);
    }

    #[test]
    fn show_refuses_what_it_cannot_read() {
        for bad in [
            // device row before any filesystem
            "\tdevid 1 size 1 used 1 path /dev/x\n",
            // a device with a humanised size
            "Label: none  uuid: aa\n\tdevid 1 size 1.00GiB used 1 path /dev/x\n",
            // no path
            "Label: none  uuid: aa\n\tdevid 1 size 1 used 1\n",
            // no uuid marker
            "Label: 'x'\n",
            // uuid with a stray character
            "Label: none  uuid: aa zz\n",
            // unquoted non-none label
            "Label: pool  uuid: aa\n",
        ] {
            assert!(filesystem_show(bad.as_bytes()).is_err(), "{bad:?}");
        }
        assert_eq!(
            filesystem_show(b"Label: none  uuid: aa\n\xff\n"),
            Err(ParseError::NotUtf8 {
                command: "filesystem show"
            })
        );
    }

    #[test]
    fn show_does_not_eat_a_second_carriage_return() {
        // The row's data is `...path /dev/x`; a `\r\r\n` ending leaves one `\r`
        // on the row, which is a token boundary (whitespace), not data of the
        // path token.
        let out = "Label: none  uuid: aa\r\r\n\tdevid 1 size 1 used 1 path /dev/x\r\n";
        // The uuid is the last field of its row, so the stray `\r` is part of
        // it, and it is refused rather than trimmed to a different value.
        assert!(filesystem_show(out.as_bytes()).is_err());
    }

    // ---- usage -----------------------------------------------------------

    #[test]
    fn usage_reads_the_overall_section_in_bytes() {
        let u = filesystem_usage(USAGE.as_bytes()).unwrap();
        assert_eq!(u.device_size, Some(8_001_574_060_032));
        assert_eq!(u.used, Some(1_099_511_627_776));
        // The `(min: N)` suffix does not leak into the value.
        assert_eq!(u.free_estimated, Some(5_300_000_000_000));
    }

    #[test]
    fn usage_ignores_the_profile_breakdown() {
        let out = format!("{USAGE}\nOverall:\n    Used:\t\t 1\n");
        let u = filesystem_usage(out.as_bytes()).unwrap();
        assert_eq!(u.used, Some(1_099_511_627_776));
    }

    #[test]
    fn usage_without_an_overall_section_is_an_error() {
        for out in [
            &b""[..],
            b"Data,single: Size:1, Used:1\n   /dev/x 1\n",
            b"\n\n",
        ] {
            assert!(matches!(
                filesystem_usage(out),
                Err(ParseError::Missing { .. })
            ));
        }
        // An `Overall:` section with no readable field is a real, empty answer.
        assert_eq!(
            filesystem_usage(b"Overall:\n").unwrap(),
            BtrfsUsageResult::default()
        );
    }

    #[test]
    fn usage_humanised_or_negative_numbers_are_absent() {
        let out = "Overall:\n    Device size:\t\t 1.00GiB\n    Used:\t\t -5\n\
                   \x20   Free (estimated):\t\t 7\t(min: 1)\n";
        let u = filesystem_usage(out.as_bytes()).unwrap();
        assert_eq!(u.device_size, None);
        assert_eq!(u.used, None);
        assert_eq!(u.free_estimated, Some(7));
    }

    // ---- subvolume list --------------------------------------------------

    #[test]
    fn list_keeps_a_trailing_space_and_an_embedded_path_word() {
        let (rows, hidden) = subvolume_list(LIST.as_bytes()).unwrap();
        assert_eq!(hidden, 0);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].path, "@data");
        assert_eq!(rows[2].path, "@data/with space ");
        assert_eq!(rows[3].path, "@data/a path b");
        assert_eq!(
            (rows[1].id, rows[1].generation, rows[1].top_level),
            (258, 42, 256)
        );
    }

    #[test]
    fn list_strips_one_line_ending_only() {
        let (rows, _) = subvolume_list(b"ID 1 gen 2 top level 5 path a\r\n").unwrap();
        assert_eq!(rows[0].path, "a");
        let (rows, _) = subvolume_list(b"ID 1 gen 2 top level 5 path a\r\r\n").unwrap();
        assert_eq!(rows[0].path, "a\r");
        let (rows, _) = subvolume_list(b"ID 1 gen 2 top level 5 path a").unwrap();
        assert_eq!(rows[0].path, "a");
    }

    #[test]
    fn list_counts_a_non_utf8_row_instead_of_mangling_it() {
        let mut out = b"ID 1 gen 2 top level 5 path ok\n".to_vec();
        out.extend_from_slice(b"ID 2 gen 2 top level 5 path bad\xff\n");
        let (rows, unreadable) = subvolume_list(&out).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(unreadable, 1);
    }

    #[test]
    fn list_removes_the_fs_tree_prefix_of_dash_a() {
        let (rows, _) = subvolume_list(
            b"ID 256 gen 9 top level 5 path <FS_TREE>/hl\nID 258 gen 9 top level 257 path hl/web/x y\n",
        )
        .unwrap();
        assert_eq!(rows[0].path, "hl");
        assert_eq!(rows[1].path, "hl/web/x y");
    }

    #[test]
    fn descendants_are_the_closure_by_parent_id() {
        let (rows, _) = subvolume_list(
            b"ID 256 gen 9 top level 5 path hl\n\
              ID 257 gen 9 top level 256 path hl/web\n\
              ID 258 gen 9 top level 257 path .snapshots/pre-1\n\
              ID 259 gen 9 top level 258 path .snapshots/pre-1/deep\n\
              ID 260 gen 9 top level 256 path hl/other\n",
        )
        .unwrap();
        let ids = |own| {
            descendants(&rows, own)
                .iter()
                .map(|r| r.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(257), [258, 259]);
        assert_eq!(ids(256), [257, 258, 259, 260]);
        assert_eq!(ids(259), Vec::<u64>::new());
        assert_eq!(ids(5), [256, 257, 258, 259, 260]);
    }

    #[test]
    fn list_refuses_a_row_it_cannot_read() {
        for bad in [
            "garbage\n",
            "ID x gen 2 top level 5 path a\n",
            "ID 1 gen 2 top level 5 path \n",
            "ID 1 gen 2 top level 5\n",
            "ID 1 gen 2 top level -5 path a\n",
            "ID 1 gen 99999999999999999999999 top level 5 path a\n",
        ] {
            assert!(subvolume_list(bad.as_bytes()).is_err(), "{bad:?}");
        }
        assert!(subvolume_list(b"").unwrap().0.is_empty());
    }

    // ---- subvolume show --------------------------------------------------

    #[test]
    fn subvolume_show_reads_the_fields_and_the_fs_path() {
        let s = subvolume_show(SUBVOL_SHOW.as_bytes()).unwrap();
        assert_eq!(s.fs_path, "@data");
        assert_eq!(s.info.uuid, "1f2e3d4c-aaaa-bbbb-cccc-ddddeeeeffff");
        assert_eq!(s.info.name.as_deref(), Some("@data"));
        assert_eq!(s.info.parent_uuid, None);
        assert_eq!(s.info.flags, None);
        assert_eq!(
            s.info.creation_time.as_deref(),
            Some("2024-01-01 00:00:00 +0000")
        );
        assert_eq!(s.info.subvolume_id, Some(256));
        assert_eq!(s.info.generation, Some(1500));
        assert_eq!(s.info.parent_id, Some(5));
        assert_eq!(s.info.top_level_id, Some(5));
    }

    #[test]
    fn subvolume_show_top_level_has_an_empty_fs_path() {
        let out = "/\n\tName: \t\t\t<FS_TREE>\n\tUUID: \t\t\taa-bb\n";
        let s = subvolume_show(out.as_bytes()).unwrap();
        assert_eq!(s.fs_path, "");
    }

    #[test]
    fn subvolume_show_snapshot_entries_are_not_fields() {
        // A snapshot path that looks like a field, listed under Snapshot(s).
        let s = subvolume_show(SUBVOL_SHOW.as_bytes()).unwrap();
        assert_ne!(s.info.uuid, "deadbeef");
        // And one listed *before* the real field is still not read, because
        // field rows are indented by exactly one tab.
        let out = "x\n\t\t\t\tUUID: evil\n\tUUID: \t\t\taa-bb\n";
        assert_eq!(subvolume_show(out.as_bytes()).unwrap().info.uuid, "aa-bb");
    }

    #[test]
    fn subvolume_show_keeps_a_trailing_space_in_a_value() {
        let out = "x\n\tName: \t\t\tweird \n\tUUID: \t\t\taa\n";
        let s = subvolume_show(out.as_bytes()).unwrap();
        assert_eq!(s.info.name.as_deref(), Some("weird "));
    }

    #[test]
    fn subvolume_show_without_a_uuid_is_an_error() {
        assert!(subvolume_show(b"").is_err());
        assert!(subvolume_show(b"x\n\tName: \t\ty\n").is_err());
        assert!(subvolume_show(b"x\n\tUUID: \t\tnot a uuid\n").is_err());
    }
}
