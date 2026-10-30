//! Parsers for `zfs` / `zpool` `-H -p` output.
//!
//! Rows come from `str::lines()` — the one splitter (`line` rule) — and
//! fields from `split('\t')`. Nothing is trimmed: a trailing space is part of
//! the last field (a dataset name may end in one). Every row must have
//! exactly the expected field count, every number must be plain decimal, and
//! every name must lie where the command was asked to look; anything else
//! fails the whole parse ([`OutputError`]), so a partial or foreign reading
//! never becomes an answer.

use std::collections::BTreeMap;

use super::OutputError;
use super::mountinfo::source_within;
use crate::path::DatasetName;
use crate::proto::zfs_ops::{
    DatasetRow, DatasetType, DiffChange, DiffFileType, ListView, Pool, PropName, PropValue,
    SnapshotName,
};

fn text<'a>(source: &'static str, bytes: &'a [u8]) -> Result<&'a str, OutputError> {
    std::str::from_utf8(bytes)
        .map_err(|_| OutputError::new(source, "the output is not UTF-8".to_string()))
}

/// The non-empty rows of `bytes`, each split into exactly `n` fields.
fn rows<'a>(
    source: &'static str,
    bytes: &'a [u8],
    n: usize,
) -> Result<Vec<Vec<&'a str>>, OutputError> {
    text(source, bytes)?
        .lines()
        .filter(|l| !l.is_empty())
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() == n {
                Ok(f)
            } else {
                Err(OutputError::new(
                    source,
                    format!("row {line:?} has {} fields, expected {n}", f.len()),
                ))
            }
        })
        .collect()
}

/// A plain decimal `u64` (`-p` output).
fn num(source: &'static str, field: &str, what: &str) -> Result<u64, OutputError> {
    if field.is_empty() || !field.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OutputError::new(
            source,
            format!("{what} {field:?} is not a number"),
        ));
    }
    field
        .parse()
        .map_err(|_| OutputError::new(source, format!("{what} {field:?} is out of range")))
}

/// `-` (ZFS's "none") or a number.
fn num_or_dash(source: &'static str, field: &str, what: &str) -> Result<Option<u64>, OutputError> {
    if field == "-" {
        Ok(None)
    } else {
        num(source, field, what).map(Some)
    }
}

fn dash_none(field: &str) -> Option<String> {
    (!field.is_empty() && field != "-").then(|| field.to_string())
}

fn dataset(source: &'static str, field: &str) -> Result<DatasetName, OutputError> {
    let d = DatasetName::parse(field)
        .map_err(|e| OutputError::new(source, format!("dataset name {field:?}: {e}")))?;
    if d.to_string() != field {
        return Err(OutputError::new(
            source,
            format!("dataset name {field:?} is not canonical"),
        ));
    }
    Ok(d)
}

fn snapshot(source: &'static str, field: &str) -> Result<SnapshotName, OutputError> {
    SnapshotName::parse(field)
        .map_err(|e| OutputError::new(source, format!("snapshot name {field:?}: {e}")))
}

/// Whether `d` is `root` or below it, within `depth` levels (`None`: any).
fn in_tree(d: &DatasetName, root: &DatasetName, depth: Option<u32>) -> bool {
    let (dc, rc) = (d.components(), root.components());
    dc.len() >= rc.len()
        && dc[..rc.len()] == *rc
        && depth.is_none_or(|n| dc.len() - rc.len() <= n as usize)
}

/// `zpool list -Hp -o name,size,alloc,free,capacity,health,fragmentation`.
///
/// # Errors
///
/// [`OutputError`].
pub fn pools(bytes: &[u8]) -> Result<Vec<Pool>, OutputError> {
    const S: &str = "zpool list";
    rows(S, bytes, 7)?
        .into_iter()
        .map(|f| {
            // A pool name is a dataset name of depth 1.
            let name = dataset(S, f[0])?;
            if name.depth() != 1 {
                return Err(OutputError::new(S, format!("pool name {:?}", f[0])));
            }
            if f[5].is_empty() || !f[5].bytes().all(|b| b.is_ascii_uppercase()) {
                return Err(OutputError::new(S, format!("health {:?}", f[5])));
            }
            Ok(Pool {
                name: f[0].to_string(),
                size: num(S, f[1], "size")?,
                alloc: num(S, f[2], "alloc")?,
                free: num(S, f[3], "free")?,
                capacity: num(S, f[4], "capacity")?,
                health: f[5].to_string(),
                fragmentation: num_or_dash(S, f[6], "fragmentation")?,
            })
        })
        .collect()
}

fn yes_no_dash(source: &'static str, field: &str) -> Result<Option<bool>, OutputError> {
    match field {
        "yes" => Ok(Some(true)),
        "no" => Ok(Some(false)),
        "-" => Ok(None),
        other => Err(OutputError::new(source, format!("mounted {other:?}"))),
    }
}

/// `zfs list -Hp -t filesystem,volume -o <view columns>` under `root`,
/// `depth` levels deep (`None`: recursive). The first row must be `root`
/// itself; every row must be in its tree.
///
/// # Errors
///
/// [`OutputError`].
pub fn list(
    bytes: &[u8],
    root: &DatasetName,
    depth: Option<u32>,
    view: ListView,
) -> Result<Vec<(DatasetName, DatasetRow)>, OutputError> {
    const S: &str = "zfs list";
    let n = match view {
        ListView::Report => 7,
        ListView::Hierarchy => 6,
        ListView::Mountpoints => 2,
        ListView::Names => 1,
    };
    let mut out = Vec::new();
    for f in rows(S, bytes, n)? {
        let name = dataset(S, f[0])?;
        if !in_tree(&name, root, depth) {
            return Err(OutputError::new(
                S,
                format!("{:?} is not in the listed tree of {root}", f[0]),
            ));
        }
        let mut row = DatasetRow {
            name: f[0].to_string(),
            ..DatasetRow::default()
        };
        match view {
            ListView::Report => {
                row.used = Some(num(S, f[1], "used")?);
                row.avail = Some(num(S, f[2], "avail")?);
                row.refer = Some(num(S, f[3], "refer")?);
                row.usedsnap = Some(num(S, f[4], "usedsnap")?);
                row.mountpoint = Some(f[5].to_string());
                row.mounted = yes_no_dash(S, f[6])?;
            }
            ListView::Hierarchy => {
                row.kind = Some(match f[1] {
                    "filesystem" => DatasetType::Filesystem,
                    "volume" => DatasetType::Volume,
                    other => return Err(OutputError::new(S, format!("type {other:?}"))),
                });
                row.mountpoint = Some(f[2].to_string());
                row.mounted = yes_no_dash(S, f[3])?;
                row.sharenfs = Some(f[4].to_string());
                row.origin = match dash_none(f[5]) {
                    None => None,
                    Some(o) => Some(snapshot(S, &o)?.to_string()),
                };
            }
            ListView::Mountpoints => row.mountpoint = Some(f[1].to_string()),
            ListView::Names => {}
        }
        out.push((name, row));
    }
    if out.first().map(|(n, _)| n) != Some(root) {
        return Err(OutputError::new(S, format!("{root} was not listed first")));
    }
    Ok(out)
}

/// One snapshot listing row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapRow {
    pub name: SnapshotName,
    pub userrefs: u64,
    pub clones: Vec<DatasetName>,
    pub creation: u64,
    pub createtxg: u64,
}

/// `zfs list -Hp -t snapshot -o name,userrefs,clones,creation,createtxg`.
/// With `root`, every snapshot must be of `root` (`recursive == false`) or
/// of a dataset in its tree.
///
/// # Errors
///
/// [`OutputError`].
pub fn snapshots(
    bytes: &[u8],
    root: &DatasetName,
    recursive: bool,
) -> Result<Vec<SnapRow>, OutputError> {
    const S: &str = "zfs list -t snapshot";
    rows(S, bytes, 5)?
        .into_iter()
        .map(|f| {
            let name = snapshot(S, f[0])?;
            let ok = if recursive {
                in_tree(name.dataset(), root, None)
            } else {
                name.dataset() == root
            };
            if !ok {
                return Err(OutputError::new(
                    S,
                    format!("{name} is not a snapshot under {root}"),
                ));
            }
            let clones = match dash_none(f[2]) {
                None => Vec::new(),
                Some(c) => c
                    .split(',')
                    .map(|c| dataset(S, c))
                    .collect::<Result<_, _>>()?,
            };
            Ok(SnapRow {
                name,
                userrefs: num(S, f[1], "userrefs")?,
                clones,
                creation: num(S, f[3], "creation")?,
                createtxg: num(S, f[4], "createtxg")?,
            })
        })
        .collect()
}

/// `zfs list -Hp -t bookmark -o name,createtxg -d 1 -- <ds>`: each
/// bookmark's name and createtxg. A bookmark is `<ds>#<name>`.
///
/// # Errors
///
/// [`OutputError`].
pub fn bookmarks(bytes: &[u8], ds: &DatasetName) -> Result<Vec<(String, u64)>, OutputError> {
    const S: &str = "zfs list -t bookmark";
    rows(S, bytes, 2)?
        .into_iter()
        .map(|f| {
            let (d, _) = f[0]
                .split_once('#')
                .ok_or_else(|| OutputError::new(S, format!("bookmark {:?}", f[0])))?;
            if dataset(S, d)? != *ds {
                return Err(OutputError::new(S, format!("{:?} is not of {ds}", f[0])));
            }
            Ok((f[0].to_string(), num(S, f[1], "createtxg")?))
        })
        .collect()
}

/// One `zfs holds -H` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    pub snapshot: SnapshotName,
    pub tag: String,
    pub timestamp: String,
}

/// `zfs holds -H`: `snapshot<TAB>tag<TAB>timestamp`. Every snapshot must be
/// one that was asked about.
///
/// # Errors
///
/// [`OutputError`].
pub fn holds(bytes: &[u8], asked: &[SnapshotName]) -> Result<Vec<Hold>, OutputError> {
    const S: &str = "zfs holds";
    rows(S, bytes, 3)?
        .into_iter()
        .map(|f| {
            let snapshot = snapshot(S, f[0])?;
            if !asked.contains(&snapshot) {
                return Err(OutputError::new(
                    S,
                    format!("{snapshot} was not asked about"),
                ));
            }
            if f[1].is_empty() {
                return Err(OutputError::new(S, "an empty tag".to_string()));
            }
            Ok(Hold {
                snapshot,
                tag: f[1].to_string(),
                timestamp: f[2].to_string(),
            })
        })
        .collect()
}

/// `zfs get -Hp -o property,value,source`: `property<TAB>value<TAB>source`.
/// A property name and a source (`inherited from <dataset>`) never contain a
/// tab, so the value is everything between the first and the last tab; a
/// user property's value may itself hold one. Exactly the requested
/// properties must come back, once each.
///
/// # Errors
///
/// [`OutputError`].
pub fn get(bytes: &[u8], asked: &[PropName]) -> Result<BTreeMap<String, PropValue>, OutputError> {
    const S: &str = "zfs get";
    let mut out = BTreeMap::new();
    for line in text(S, bytes)?.lines().filter(|l| !l.is_empty()) {
        let (prop, rest) = line
            .split_once('\t')
            .ok_or_else(|| OutputError::new(S, format!("row {line:?}")))?;
        let (value, source) = rest
            .rsplit_once('\t')
            .ok_or_else(|| OutputError::new(S, format!("row {line:?}")))?;
        if !asked.iter().any(|p| p.as_str() == prop) {
            return Err(OutputError::new(S, format!("{prop:?} was not asked for")));
        }
        let v = PropValue {
            value: value.to_string(),
            source: source.to_string(),
        };
        if out.insert(prop.to_string(), v).is_some() {
            return Err(OutputError::new(S, format!("{prop:?} came back twice")));
        }
    }
    if let Some(missing) = asked.iter().find(|p| !out.contains_key(p.as_str())) {
        return Err(OutputError::new(S, format!("{missing} did not come back")));
    }
    Ok(out)
}

/// A dataset's `mountpoint` and `canmount`, as `zfs get -p` prints them
/// (`-` for a volume).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountProps {
    pub mountpoint: String,
    pub canmount: String,
}

/// `zfs get -Hp -o name,property,value -- mountpoint,canmount <ds>…`:
/// `name<TAB>property<TAB>value`. A dataset name and a property name never
/// hold a tab, so the value is everything after the second one (a
/// mountpoint may). Every asked dataset must come back with both
/// properties, once each, and nothing else.
///
/// # Errors
///
/// [`OutputError`].
pub fn mount_props(
    bytes: &[u8],
    asked: &[DatasetName],
) -> Result<BTreeMap<DatasetName, MountProps>, OutputError> {
    const S: &str = "zfs get mountpoint,canmount";
    let mut seen: BTreeMap<DatasetName, (Option<String>, Option<String>)> = BTreeMap::new();
    for line in text(S, bytes)?.lines().filter(|l| !l.is_empty()) {
        let bad = || OutputError::new(S, format!("row {line:?}"));
        let (name, rest) = line.split_once('\t').ok_or_else(bad)?;
        let (prop, value) = rest.split_once('\t').ok_or_else(bad)?;
        let d = dataset(S, name)?;
        if !asked.contains(&d) {
            return Err(OutputError::new(S, format!("{name:?} was not asked about")));
        }
        let slot = seen.entry(d).or_default();
        let field = match prop {
            "mountpoint" => &mut slot.0,
            "canmount" => &mut slot.1,
            other => return Err(OutputError::new(S, format!("{other:?} was not asked for"))),
        };
        if field.replace(value.to_string()).is_some() {
            return Err(OutputError::new(
                S,
                format!("{name} {prop} came back twice"),
            ));
        }
    }
    asked
        .iter()
        .map(|d| match seen.remove(d) {
            Some((Some(mountpoint), Some(canmount))) => Ok((
                d.clone(),
                MountProps {
                    mountpoint,
                    canmount,
                },
            )),
            _ => Err(OutputError::new(S, format!("{d} did not come back whole"))),
        })
        .collect()
}

/// What `zfs destroy -r -n -v` reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DryRun {
    pub would_destroy: Vec<String>,
    pub reclaim: Option<String>,
}

/// `zfs destroy -r -n -v`: `would destroy <name>` and `would reclaim <size>`
/// rows. A name outside `root`'s tree, or any other row, fails.
///
/// # Errors
///
/// [`OutputError`].
pub fn dry_run(bytes: &[u8], root: &DatasetName) -> Result<DryRun, OutputError> {
    const S: &str = "zfs destroy -nv";
    let mut dry = DryRun::default();
    let root_s = root.to_string();
    for line in text(S, bytes)?.lines().filter(|l| !l.is_empty()) {
        if let Some(name) = line.strip_prefix("would destroy ") {
            if !source_within(name, &root_s) {
                return Err(OutputError::new(
                    S,
                    format!("it would destroy {name:?}, outside {root}"),
                ));
            }
            dry.would_destroy.push(name.to_string());
        } else if let Some(size) = line.strip_prefix("would reclaim ") {
            dry.reclaim = Some(size.to_string());
        } else {
            return Err(OutputError::new(S, format!("row {line:?}")));
        }
    }
    Ok(dry)
}

/// One `zfs diff -H -F` row, its paths decoded into the bytes the
/// filesystem holds (absolute: the mountpoint is part of them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffRow {
    pub change: DiffChange,
    pub file_type: DiffFileType,
    pub path: Vec<u8>,
    /// A rename's new path.
    pub new_path: Option<Vec<u8>>,
    /// `M` with a link-count change: the `(+N)` / `(-N)` column.
    pub link_delta: Option<i64>,
}

/// Decode one `zfs diff` path. libzfs writes every byte that is not
/// printable ASCII other than space (`0x21..=0x7e`), and `\` itself, as `\`
/// plus exactly four octal digits (`\0040` for a space); every other byte is
/// written as itself. Anything else (a raw space, tab or non-ASCII byte, a
/// short or out-of-range escape) is not this format and fails.
fn diff_path(source: &'static str, field: &str) -> Result<Vec<u8>, OutputError> {
    let bad = |why: &str| OutputError::new(source, format!("path {field:?}: {why}"));
    let b = field.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => {
                let digits = b.get(i + 1..i + 5).ok_or_else(|| bad("short escape"))?;
                if !digits.iter().all(|d| (b'0'..=b'7').contains(d)) {
                    return Err(bad("escape is not four octal digits"));
                }
                let v = digits
                    .iter()
                    .fold(0u32, |acc, d| acc * 8 + u32::from(d - b'0'));
                out.push(u8::try_from(v).map_err(|_| bad("escape above \\0377"))?);
                i += 5;
            }
            0x21..=0x7e => {
                out.push(b[i]);
                i += 1;
            }
            _ => return Err(bad("unescaped byte")),
        }
    }
    if out.first() != Some(&b'/') {
        return Err(bad("not absolute"));
    }
    Ok(out)
}

fn diff_type(source: &'static str, field: &str) -> Result<DiffFileType, OutputError> {
    Ok(match field {
        "F" => DiffFileType::File,
        "/" => DiffFileType::Dir,
        "@" => DiffFileType::Symlink,
        "B" => DiffFileType::BlockDevice,
        "C" => DiffFileType::CharDevice,
        "|" => DiffFileType::Fifo,
        "=" => DiffFileType::Socket,
        ">" => DiffFileType::Door,
        "P" => DiffFileType::EventPort,
        "?" => DiffFileType::Unknown,
        _ => {
            return Err(OutputError::new(source, format!("file type {field:?}")));
        }
    })
}

/// `(+N)` / `(-N)`: a link-count change.
fn link_delta(source: &'static str, field: &str) -> Result<i64, OutputError> {
    let bad = || OutputError::new(source, format!("link count change {field:?}"));
    let inner = field
        .strip_prefix('(')
        .and_then(|f| f.strip_suffix(')'))
        .ok_or_else(bad)?;
    let (neg, digits) = match inner.split_at_checked(1) {
        Some(("+", d)) => (false, d),
        Some(("-", d)) => (true, d),
        _ => return Err(bad()),
    };
    let n = i64::try_from(num(source, digits, "link count change")?).map_err(|_| bad())?;
    Ok(if neg { -n } else { n })
}

/// `zfs diff -H -F`: `<change>\t<type>\t<path>`, plus `\t<new path>` for a
/// rename (`R`) and `\t(<+|->N)` for a link-count change (`M`). Paths are
/// decoded ([`diff_path`]); an unknown change or type character, a wrong
/// field count, or a malformed path fails the whole parse.
///
/// # Errors
///
/// [`OutputError`].
pub fn diff(bytes: &[u8]) -> Result<Vec<DiffRow>, OutputError> {
    const S: &str = "zfs diff";
    text(S, bytes)?
        .lines()
        .filter(|l| !l.is_empty())
        .map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            let bad = || OutputError::new(S, format!("row {line:?}"));
            if f.len() < 3 {
                return Err(bad());
            }
            let file_type = diff_type(S, f[1])?;
            let path = diff_path(S, f[2])?;
            let (change, new_path, link) = match (f[0], f.len()) {
                ("+", 3) => (DiffChange::Added, None, None),
                ("-", 3) => (DiffChange::Removed, None, None),
                ("M", 3) => (DiffChange::Modified, None, None),
                ("M", 4) => (DiffChange::Modified, None, Some(link_delta(S, f[3])?)),
                ("R", 4) => (DiffChange::Renamed, Some(diff_path(S, f[3])?), None),
                _ => return Err(bad()),
            };
            Ok(DiffRow {
                change,
                file_type,
                path,
                new_path,
                link_delta: link,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::zfs_ops::{ReadProp, UserProp};

    fn ds(s: &str) -> DatasetName {
        DatasetName::parse(s).unwrap()
    }

    #[test]
    fn pools_parse_real_rows() {
        // `zpool list -Hp -o name,size,alloc,free,capacity,health,fragmentation`
        // on OpenZFS 2.2.
        let out = b"fast\t3985729650688\t1186433003520\t2799296647168\t29\tONLINE\t7\n\
zpool\t15994458210304\t9437184000000\t6557274210304\t59\tDEGRADED\t-\n";
        let p = pools(out).unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].name, "fast");
        assert_eq!(p[0].capacity, 29);
        assert_eq!(p[0].fragmentation, Some(7));
        assert_eq!(p[1].health, "DEGRADED");
        assert_eq!(p[1].fragmentation, None);
        for bad in [
            &b"fast\t1\t2\t3\t4\tONLINE\n"[..],
            b"fast\t1G\t2\t3\t4\tONLINE\t-\n",
            b"fast/x\t1\t2\t3\t4\tONLINE\t-\n",
            b"fast\t1\t2\t3\t4\tonline\t-\n",
        ] {
            assert!(pools(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn list_rows_keep_trailing_spaces_and_stay_in_the_tree() {
        let out = b"tank/a\t1000\t2000\t300\t40\t/tank/a\tyes\n\
tank/a/my app \t10\t2000\t3\t0\t/tank/a/my app \tno\n\
tank/a/vol\t10\t2000\t3\t0\t-\t-\n";
        let rows = list(out, &ds("tank/a"), None, ListView::Report).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1].1.name, "tank/a/my app ");
        assert_eq!(rows[1].1.mountpoint.as_deref(), Some("/tank/a/my app "));
        assert_eq!(rows[1].1.mounted, Some(false));
        assert_eq!(rows[2].1.mounted, None);
        // Depth bound, foreign rows, root not first.
        assert!(list(out, &ds("tank/a"), Some(0), ListView::Report).is_err());
        assert!(list(b"tank/b\t1\n", &ds("tank/a"), None, ListView::Names).is_err());
        assert!(list(b"tank/ab\n", &ds("tank/a"), None, ListView::Names).is_err());
        assert!(list(b"tank/a/x\ntank/a\n", &ds("tank/a"), None, ListView::Names).is_err());
        assert!(list(b"", &ds("tank/a"), None, ListView::Names).is_err());
        assert!(list(b"tank/a\t/x\n", &ds("tank/a"), None, ListView::Names).is_err());
        assert!(list(b"tank//a\n", &ds("tank/a"), None, ListView::Names).is_err());
    }

    #[test]
    fn hierarchy_rows() {
        let out = b"tank/a\tfilesystem\t/tank/a\tyes\trw=@10.0.0.0/8\t-\n\
tank/a/c\tfilesystem\t/tank/a/c\tyes\toff\ttank/b@pre-x-20260101T000000\n\
tank/a/v\tvolume\t-\t-\toff\t-\n";
        let rows = list(out, &ds("tank/a"), Some(1), ListView::Hierarchy).unwrap();
        assert_eq!(rows[0].1.kind, Some(DatasetType::Filesystem));
        assert_eq!(rows[0].1.sharenfs.as_deref(), Some("rw=@10.0.0.0/8"));
        assert_eq!(
            rows[1].1.origin.as_deref(),
            Some("tank/b@pre-x-20260101T000000")
        );
        assert_eq!(rows[2].1.kind, Some(DatasetType::Volume));
        assert!(
            list(
                b"tank/a\tsnapshot\t-\t-\t-\t-\n",
                &ds("tank/a"),
                None,
                ListView::Hierarchy
            )
            .is_err()
        );
    }

    #[test]
    fn snapshot_rows() {
        let out = b"tank/a@pre-x-20260101T000000\t0\t-\t1767225600\t100\n\
tank/a@manual \t2\ttank/c,tank/d e\t1767225700\t110\n";
        let s = snapshots(out, &ds("tank/a"), false).unwrap();
        assert_eq!(s[1].name.snap(), "manual ");
        assert_eq!(s[1].userrefs, 2);
        assert_eq!(s[1].clones, [ds("tank/c"), ds("tank/d e")]);
        assert_eq!(s[1].createtxg, 110);
        assert!(snapshots(b"tank/a/b@x\t0\t-\t1\t1\n", &ds("tank/a"), false).is_err());
        assert!(snapshots(b"tank/a/b@x\t0\t-\t1\t1\n", &ds("tank/a"), true).is_ok());
        assert!(snapshots(b"tank/ab@x\t0\t-\t1\t1\n", &ds("tank/a"), true).is_err());
        assert!(snapshots(b"tank/a\t0\t-\t1\t1\n", &ds("tank/a"), true).is_err());
        assert!(snapshots(b"tank/a@x\t-\t-\t1\t1\n", &ds("tank/a"), true).is_err());
    }

    #[test]
    fn bookmark_rows() {
        let b = bookmarks(b"tank/a#bm1\t120\n", &ds("tank/a")).unwrap();
        assert_eq!(b, [("tank/a#bm1".to_string(), 120)]);
        assert!(bookmarks(b"tank/b#bm1\t120\n", &ds("tank/a")).is_err());
        assert!(bookmarks(b"tank/a@x\t120\n", &ds("tank/a")).is_err());
    }

    #[test]
    fn hold_rows() {
        let asked = [SnapshotName::parse("tank/a@x").unwrap()];
        // `zfs holds -H` on OpenZFS 2.2.
        let h = holds(b"tank/a@x\tkeep me\tTue Oct  6 12:00 2026\n", &asked).unwrap();
        assert_eq!(h[0].tag, "keep me");
        assert_eq!(h[0].timestamp, "Tue Oct  6 12:00 2026");
        assert!(holds(b"tank/a@y\tk\tt\n", &asked).is_err());
        assert!(holds(b"tank/a@x\t\tt\n", &asked).is_err());
        assert!(holds(b"tank/a@x\tk\n", &asked).is_err());
    }

    #[test]
    fn get_rows() {
        let asked = [
            PropName::Native(ReadProp::Mountpoint),
            PropName::User(UserProp::parse("dredge:ttl").unwrap()),
        ];
        let out = b"mountpoint\t/tank/a b \tinherited from tank\n\
dredge:ttl\t7d\twith\ttab\tlocal\n";
        let g = get(out, &asked).unwrap();
        assert_eq!(g["mountpoint"].value, "/tank/a b ");
        assert_eq!(g["mountpoint"].source, "inherited from tank");
        assert_eq!(g["dredge:ttl"].value, "7d\twith\ttab");
        assert_eq!(g["dredge:ttl"].source, "local");
        assert!(get(b"mountpoint\t/x\tlocal\n", &asked).is_err());
        assert!(
            get(
                b"used\t1\t-\nmountpoint\t/x\tlocal\ndredge:ttl\t-\t-\n",
                &asked
            )
            .is_err()
        );
        assert!(get(b"mountpoint\t/x\n", &asked).is_err());
    }

    #[test]
    fn dry_run_rows() {
        let out = b"would destroy tank/a@pre-x\nwould destroy tank/a/b\nwould destroy tank/a\nwould reclaim 1.21G\n";
        let d = dry_run(out, &ds("tank/a")).unwrap();
        assert_eq!(d.would_destroy, ["tank/a@pre-x", "tank/a/b", "tank/a"]);
        assert_eq!(d.reclaim.as_deref(), Some("1.21G"));
        assert!(dry_run(b"would destroy tank/b\n", &ds("tank/a")).is_err());
        assert!(dry_run(b"destroying tank/a\n", &ds("tank/a")).is_err());
    }

    #[test]
    fn mount_props_rows() {
        let asked = [ds("tank/a"), ds("tank/a/b c")];
        let m = mount_props(
            b"tank/a\tmountpoint\t/srv/a\ttab \ntank/a\tcanmount\ton\ntank/a/b c\tmountpoint\t-\ntank/a/b c\tcanmount\t-\n",
            &asked,
        )
        .unwrap();
        // The value keeps its tab and trailing space.
        assert_eq!(m[&ds("tank/a")].mountpoint, "/srv/a\ttab ");
        assert_eq!(m[&ds("tank/a/b c")].canmount, "-");
        for bad in [
            &b"tank/a\tmountpoint\t/a\ntank/a\tcanmount\ton\n"[..],
            b"tank/a\tmountpoint\t/a\ntank/a\tmountpoint\t/b\ntank/a\tcanmount\ton\n",
            b"tank/x\tmountpoint\t/a\n",
            b"tank/a\tused\t1\n",
            b"tank/a mountpoint /a\n",
        ] {
            assert!(mount_props(bad, &asked).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn diff_rows_decode_each_change_kind() {
        // `zfs diff -H -F`: a space is `\0040`, a tab `\0011`, a newline
        // `\0012`, a backslash `\0134`, each UTF-8 byte its own escape.
        let out = b"M\t/\t/tank/data/\n\
+\tF\t/tank/data/new\\0040file\n\
-\tF\t/tank/data/old\\0011tab\n\
M\tF\t/tank/data/a\\0012b\n\
R\tF\t/tank/data/x\\0134y\t/tank/data/\\0303\\0251t\\0303\\0251\n\
M\tF\t/tank/data/linked\t(+1)\n\
M\t/\t/tank/data/dir\t(-2)\n\
+\t@\t/tank/data/link\n";
        let rows = diff(out).unwrap();
        assert_eq!(rows.len(), 8);
        assert_eq!(rows[0].change, DiffChange::Modified);
        assert_eq!(rows[0].file_type, DiffFileType::Dir);
        assert_eq!(rows[0].path, b"/tank/data/");
        assert_eq!(rows[1].change, DiffChange::Added);
        assert_eq!(rows[1].path, b"/tank/data/new file");
        assert_eq!(rows[2].change, DiffChange::Removed);
        assert_eq!(rows[2].path, b"/tank/data/old\ttab");
        assert_eq!(rows[3].path, b"/tank/data/a\nb");
        assert_eq!(rows[4].change, DiffChange::Renamed);
        assert_eq!(rows[4].path, b"/tank/data/x\\y");
        assert_eq!(
            rows[4].new_path.as_deref(),
            Some("/tank/data/\u{e9}t\u{e9}".as_bytes())
        );
        assert_eq!(rows[5].link_delta, Some(1));
        assert_eq!(rows[6].link_delta, Some(-2));
        assert_eq!(rows[6].file_type, DiffFileType::Dir);
        assert_eq!(rows[7].file_type, DiffFileType::Symlink);
        assert!(diff(b"").unwrap().is_empty());
    }

    #[test]
    fn diff_rows_fail_closed_on_any_other_shape() {
        for bad in [
            &b"+\tF\t/a b\n"[..],
            b"+\tF\t/a\\040b\n",
            b"+\tF\t/a\\0400\n",
            b"+\tF\t/a\\0089\n",
            b"+\tF\t/a\\\n",
            b"+\tF\trelative\n",
            b"+\tF\t/a\t/b\n",
            b"R\tF\t/a\n",
            b"M\tF\t/a\t(1)\n",
            b"M\tF\t/a\t+1\n",
            b"M\tF\t/a\t(+x)\n",
            b"X\tF\t/a\n",
            b"+\tZ\t/a\n",
            b"+\t/a\n",
            b"M /tank/data/a\n",
            b"+\tF\t/caf\xc3\xa9\n",
        ] {
            assert!(diff(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }
}
