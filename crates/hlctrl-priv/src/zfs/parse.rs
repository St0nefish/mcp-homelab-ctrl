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
    DatasetRow, DatasetType, DiffChange, DiffKind, ListView, Pool, PropName, PropValue,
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
    /// Listed with [`snapshots_with_guid`] only.
    pub guid: Option<u64>,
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
    snapshots_of(bytes, root, recursive, false)
}

/// [`snapshots`] of `zfs list -Hp -t snapshot -o
/// name,userrefs,clones,creation,createtxg,guid`.
///
/// # Errors
///
/// [`OutputError`].
pub fn snapshots_with_guid(
    bytes: &[u8],
    root: &DatasetName,
    recursive: bool,
) -> Result<Vec<SnapRow>, OutputError> {
    snapshots_of(bytes, root, recursive, true)
}

fn snapshots_of(
    bytes: &[u8],
    root: &DatasetName,
    recursive: bool,
    with_guid: bool,
) -> Result<Vec<SnapRow>, OutputError> {
    const S: &str = "zfs list -t snapshot";
    rows(S, bytes, if with_guid { 6 } else { 5 })?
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
                guid: if with_guid {
                    Some(num(S, f[5], "guid")?)
                } else {
                    None
                },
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

/// One `zfs diff -H -F` row, paths decoded to their bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffRow {
    pub change: DiffChange,
    pub kind: DiffKind,
    pub path: Vec<u8>,
    /// `R` rows only.
    pub new_path: Option<Vec<u8>>,
    /// `M` rows for a link-count change only (`(+1)`, `(-2)`).
    pub link_delta: Option<i64>,
}

/// A `zfs diff` path field: every byte that is not printable ASCII, a
/// space or a backslash is written `\` and four octal digits (`\0040` for a
/// space, `\0134` for `\`), so a raw field holds only `!`..`~`. Anything else
/// (a raw space or control byte, a short or out-of-range escape, a relative
/// path) fails the row.
fn diff_path(field: &str) -> Result<Vec<u8>, OutputError> {
    const S: &str = "zfs diff";
    let bad = |why: &str| OutputError::new(S, format!("path {field:?}: {why}"));
    if !field.starts_with('/') {
        return Err(bad("not absolute"));
    }
    let raw = field.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let b = raw[i];
        if !(b'!'..=b'~').contains(&b) {
            return Err(bad("an unescaped byte"));
        }
        if b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }
        let digits = raw
            .get(i + 1..i + 5)
            .filter(|d| d[0] == b'0' && d.iter().all(|c| (b'0'..=b'7').contains(c)))
            .ok_or_else(|| bad("a malformed escape"))?;
        let value = digits.iter().fold(0u32, |v, c| v * 8 + u32::from(c - b'0'));
        out.push(u8::try_from(value).map_err(|_| bad("an escape past 0377"))?);
        i += 5;
    }
    Ok(out)
}

/// `zfs diff -H -F <from> <to>`: `<change>\t<type>\t<path>`, a rename
/// `R\t<type>\t<old>\t<new>`, a link-count change `M\t<type>\t<path>\t(+N)`.
/// One row; the caller splits the output (`Cmd::capture_lines`) and drops
/// empty rows.
///
/// # Errors
///
/// [`OutputError`] for any other shape.
pub fn diff_row(line: &[u8]) -> Result<DiffRow, OutputError> {
    const S: &str = "zfs diff";
    let line = text(S, line)?;
    let bad = || OutputError::new(S, format!("row {line:?}"));
    let f: Vec<&str> = line.split('\t').collect();
    if f.len() < 3 || f.len() > 4 {
        return Err(bad());
    }
    let change = match f[0] {
        "M" => DiffChange::Modified,
        "+" => DiffChange::Added,
        "-" => DiffChange::Removed,
        "R" => DiffChange::Renamed,
        _ => return Err(bad()),
    };
    let kind = match f[1] {
        "F" => DiffKind::File,
        "/" => DiffKind::Dir,
        "@" => DiffKind::Symlink,
        "B" => DiffKind::Block,
        "C" => DiffKind::Char,
        "|" => DiffKind::Fifo,
        "=" => DiffKind::Socket,
        ">" => DiffKind::Door,
        "P" => DiffKind::Port,
        "?" => DiffKind::Unknown,
        _ => return Err(bad()),
    };
    let path = diff_path(f[2])?;
    let (new_path, link_delta) = match (change, f.get(3)) {
        (DiffChange::Renamed, Some(new)) => (Some(diff_path(new)?), None),
        (DiffChange::Renamed, None) => return Err(bad()),
        (DiffChange::Modified, Some(delta)) => (None, Some(link_delta(delta).ok_or_else(bad)?)),
        (_, Some(_)) => return Err(bad()),
        (_, None) => (None, None),
    };
    Ok(DiffRow {
        change,
        kind,
        path,
        new_path,
        link_delta,
    })
}

/// `(+N)` / `(-N)`, a signed decimal (`%+d`).
fn link_delta(field: &str) -> Option<i64> {
    let inner = field.strip_prefix('(')?.strip_suffix(')')?;
    let (sign, digits) = inner.split_at_checked(1)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: i64 = digits.parse().ok()?;
    match sign {
        "+" => Some(n),
        "-" => Some(-n),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::zfs_ops::{ReadProp, UserProp};

    #[test]
    fn diff_rows_decode_escapes_and_renames() {
        let r = diff_row(b"M\t/\t/tank/data/").unwrap();
        assert_eq!((r.change, r.kind), (DiffChange::Modified, DiffKind::Dir));
        assert_eq!(r.path, b"/tank/data/");
        let r = diff_row(b"+\tF\t/tank/data/a\\0040b\\0134c\\0011d").unwrap();
        assert_eq!(r.change, DiffChange::Added);
        assert_eq!(r.path, b"/tank/data/a b\\c\td");
        let r = diff_row(b"-\t@\t/tank/data/link").unwrap();
        assert_eq!((r.change, r.kind), (DiffChange::Removed, DiffKind::Symlink));
        let r = diff_row(b"R\tF\t/tank/data/old\\0040name\t/tank/data/new").unwrap();
        assert_eq!(r.change, DiffChange::Renamed);
        assert_eq!(r.path, b"/tank/data/old name");
        assert_eq!(r.new_path.as_deref(), Some(&b"/tank/data/new"[..]));
        let r = diff_row(b"M\tF\t/tank/data/hard\t(+1)").unwrap();
        assert_eq!(r.link_delta, Some(1));
        assert_eq!(
            diff_row(b"M\tF\t/tank/data/hard\t(-2)").unwrap().link_delta,
            Some(-2)
        );
        // UTF-8 bytes arrive escaped and decode to themselves.
        let r = diff_row(b"+\tF\t/tank/data/\\0303\\0251").unwrap();
        assert_eq!(r.path, "/tank/data/é".as_bytes());
        // A non-UTF-8 name decodes; the op decides what to do with it.
        assert_eq!(diff_row(b"+\tF\t/t/\\0377").unwrap().path, b"/t/\xff");
    }

    #[test]
    fn diff_rows_fail_closed_on_any_other_shape() {
        for bad in [
            &b"M\tF"[..],
            b"X\tF\t/a",
            b"M\tZ\t/a",
            b"M\tF\trelative",
            b"M\tF\t/a b",
            b"M\tF\t/a\\040",
            b"M\tF\t/a\\0400",
            b"M\tF\t/a\\",
            b"M\tF\t/a\\0x41",
            b"R\tF\t/a",
            b"+\tF\t/a\t/b",
            b"M\tF\t/a\t(1)",
            b"M\tF\t/a\t(+)",
            b"M\tF\t/a\t/b\t/c",
            b"M\tF\t/a\xff",
        ] {
            assert!(diff_row(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    fn ds(s: &str) -> DatasetName {
        DatasetName::parse(s).unwrap()
    }

    #[test]
    fn pools_parse_real_rows() {
        // `zpool list -Hp -o name,size,alloc,free,capacity,health,fragmentation`
        // on OpenZFS 2.2.
        let out = b"pool1\t3985729650688\t1186433003520\t2799296647168\t29\tONLINE\t7\n\
pool4\t15994458210304\t9437184000000\t6557274210304\t59\tDEGRADED\t-\n";
        let p = pools(out).unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].name, "pool1");
        assert_eq!(p[0].capacity, 29);
        assert_eq!(p[0].fragmentation, Some(7));
        assert_eq!(p[1].health, "DEGRADED");
        assert_eq!(p[1].fragmentation, None);
        for bad in [
            &b"pool1\t1\t2\t3\t4\tONLINE\n"[..],
            b"pool1\t1G\t2\t3\t4\tONLINE\t-\n",
            b"pool1/x\t1\t2\t3\t4\tONLINE\t-\n",
            b"pool1\t1\t2\t3\t4\tonline\t-\n",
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
}
