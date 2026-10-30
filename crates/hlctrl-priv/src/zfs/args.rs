//! Every `zfs` and `zpool` argv the helper runs (§11.6).
//!
//! Each builder takes a [`Cmd`] for the program (no argv yet) and typed
//! values, and returns the whole command. Verbs and flags are static
//! fragments; every value is one element through [`ArgValue`], and every
//! caller-derived operand follows a `--` this module emits. There is no
//! builder that takes a flag, and none that can emit `-R`, `-f`, `create -p`
//! or `destroy -d`: those fragments are not written anywhere in this file
//! (`args::tests::forbidden_flags_are_not_written`). Only
//! [`destroy_tree`] and [`rollback`] emit `-r`.
//!
//! Composite elements (`<k>=<v>`, `mountpoint=<path>`, a property list) are
//! one validated value type each; nothing here `format!`s an element.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};

use crate::exec::cmd::{ArgValue, ArgvError, Cmd, sealed};
use crate::path::DatasetName;
use crate::proto::zfs_ops::{
    Dataset, HoldTag, ListDepth, ListView, MountpointPath, PropName, SetProp, SnapshotName,
};

macro_rules! display_arg {
    ($($t:ty),* $(,)?) => {$(
        impl sealed::Sealed for $t {}
        impl ArgValue for $t {
            fn to_arg(&self) -> Cow<'_, OsStr> {
                Cow::Owned(OsString::from(self.to_string()))
            }
        }
    )*};
}

display_arg!(Dataset, SnapshotName, HoldTag, SetProp);

/// `<prop>=<value>` for `zfs create -o` and `zfs set`, built only from a
/// settable property and a value that passed its per-property check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropAssign {
    prop: SetProp,
    value: String,
}

impl PropAssign {
    /// # Errors
    ///
    /// The rule `value` broke for `prop`.
    pub fn new(prop: SetProp, value: &str) -> Result<Self, &'static str> {
        prop.check_value(value)?;
        Ok(Self {
            prop,
            value: value.to_string(),
        })
    }

    pub fn prop(&self) -> &SetProp {
        &self.prop
    }
}

impl sealed::Sealed for PropAssign {}
impl ArgValue for PropAssign {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        let mut s = OsString::from(self.prop.as_str());
        s.push("=");
        s.push(&self.value);
        Cow::Owned(s)
    }
}

/// `mountpoint=<path>` for `zfs create -o`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountpointAssign(pub MountpointPath);

impl sealed::Sealed for MountpointAssign {}
impl ArgValue for MountpointAssign {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        let mut s = OsString::from("mountpoint=");
        s.push(self.0.as_str());
        Cow::Owned(s)
    }
}

/// A non-empty, comma-joined property list for `zfs get`. A `PropName`
/// cannot contain `,`, so the list cannot be extended by a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropList(Vec<PropName>);

impl PropList {
    /// `None` for an empty list.
    pub fn new(props: Vec<PropName>) -> Option<Self> {
        (!props.is_empty()).then_some(Self(props))
    }
}

impl sealed::Sealed for PropList {}
impl ArgValue for PropList {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        let joined = self
            .0
            .iter()
            .map(PropName::as_str)
            .collect::<Vec<_>>()
            .join(",");
        Cow::Owned(OsString::from(joined))
    }
}

/// The columns `zfs.pools` reads.
pub const POOL_COLUMNS: &str = "name,size,alloc,free,capacity,health,fragmentation";

/// The columns of a `zfs.list` view.
pub const fn view_columns(view: ListView) -> &'static str {
    match view {
        ListView::Report => "name,used,avail,refer,usedsnap,mountpoint,mounted",
        ListView::Hierarchy => "name,type,mountpoint,mounted,sharenfs,origin",
        ListView::Mountpoints => "name,mountpoint",
        ListView::Names => "name",
    }
}

/// The columns of a snapshot listing.
pub const SNAPSHOT_COLUMNS: &str = "name,userrefs,clones,creation,createtxg";

/// `$ZPOOL list -Hp -o <POOL_COLUMNS>`.
pub fn pools(zpool: Cmd<'_>) -> Cmd<'_> {
    zpool.lits(&["list", "-Hp", "-o", POOL_COLUMNS])
}

/// `$ZFS list -Hp -t filesystem,volume {-d N | -r} -o <cols> -- <ds>`.
///
/// # Errors
///
/// [`ArgvError`] (a value the builder cannot place).
pub fn list<'a>(
    zfs: Cmd<'a>,
    root: &DatasetName,
    depth: ListDepth,
    view: ListView,
) -> Result<Cmd<'a>, ArgvError> {
    let c = zfs.lits(&["list", "-Hp", "-t", "filesystem,volume"]);
    let c = match depth {
        ListDepth::Exact(n) => c.lit("-d").arg(&n.get())?,
        ListDepth::Recursive => c.lit("-r"),
    };
    c.lits(&["-o", view_columns(view)])
        .end_of_options()
        .arg(root)
}

/// The snapshots of `root` (`-d 1`), or of its whole tree (`-r`), in
/// creation order: `$ZFS list -Hp -t snapshot -o <SNAPSHOT_COLUMNS> -s
/// createtxg {-r | -d 1} -- <ds>`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn snapshots<'a>(
    zfs: Cmd<'a>,
    root: &DatasetName,
    recursive: bool,
) -> Result<Cmd<'a>, ArgvError> {
    let c = zfs.lits(&[
        "list",
        "-Hp",
        "-t",
        "snapshot",
        "-o",
        SNAPSHOT_COLUMNS,
        "-s",
        "createtxg",
    ]);
    let c = if recursive {
        c.lit("-r")
    } else {
        c.lits(&["-d", "1"])
    };
    c.end_of_options().arg(root)
}

/// One snapshot's row: `$ZFS list -Hp -t snapshot -o <SNAPSHOT_COLUMNS> --
/// <snap>`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn snapshot_row<'a>(zfs: Cmd<'a>, snap: &SnapshotName) -> Result<Cmd<'a>, ArgvError> {
    zfs.lits(&["list", "-Hp", "-t", "snapshot", "-o", SNAPSHOT_COLUMNS])
        .end_of_options()
        .arg(snap)
}

/// `$ZFS list -Hp -t bookmark -o name,createtxg -d 1 -- <ds>`: the bookmarks
/// `zfs rollback -r` would also destroy.
///
/// # Errors
///
/// [`ArgvError`].
pub fn bookmarks<'a>(zfs: Cmd<'a>, ds: &DatasetName) -> Result<Cmd<'a>, ArgvError> {
    zfs.lits(&[
        "list",
        "-Hp",
        "-t",
        "bookmark",
        "-o",
        "name,createtxg",
        "-d",
        "1",
    ])
    .end_of_options()
    .arg(ds)
}

/// `$ZFS holds -H -- <snap>…`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn holds<'a>(zfs: Cmd<'a>, snaps: &[SnapshotName]) -> Result<Cmd<'a>, ArgvError> {
    zfs.lits(&["holds", "-H"]).end_of_options().args(snaps)
}

/// What `zfs diff` compares a snapshot with.
#[derive(Debug, Clone, Copy)]
pub enum DiffTo<'v> {
    /// A later snapshot of the same dataset.
    Snapshot(&'v SnapshotName),
    /// The live filesystem.
    Live(&'v DatasetName),
}

/// `$ZFS diff -H -F -- <from> <to>`: tab-separated rows with a file-type
/// column, every path octal-escaped. Never `-h` (unescaped names could hold
/// a tab or newline) and never `-t`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn diff<'a>(zfs: Cmd<'a>, from: &SnapshotName, to: DiffTo<'_>) -> Result<Cmd<'a>, ArgvError> {
    let c = zfs.lits(&["diff", "-H", "-F"]).end_of_options().arg(from)?;
    match to {
        DiffTo::Snapshot(s) => c.arg(s),
        DiffTo::Live(d) => c.arg(d),
    }
}

/// `$ZFS get -Hp -o property,value,source -- <csv> <ds>`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn get<'a>(zfs: Cmd<'a>, props: &PropList, ds: &DatasetName) -> Result<Cmd<'a>, ArgvError> {
    zfs.lits(&["get", "-Hp", "-o", "property,value,source"])
        .end_of_options()
        .arg(props)?
        .arg(ds)
}

/// The mount properties of exactly `datasets`, mounted or not:
/// `$ZFS get -Hp -o name,property,value -- mountpoint,canmount <ds>…`.
/// Never `-r` or `-d`: the caller names every dataset.
///
/// # Errors
///
/// [`ArgvError`].
pub fn mount_props<'a>(zfs: Cmd<'a>, datasets: &[DatasetName]) -> Result<Cmd<'a>, ArgvError> {
    zfs.lits(&["get", "-Hp", "-o", "name,property,value"])
        .end_of_options()
        .lit("mountpoint,canmount")
        .args(datasets)
}

/// `$ZFS snapshot -o <ttl> -- <ds>@<name>`. Never `-r`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn snapshot<'a>(
    zfs: Cmd<'a>,
    ttl: &PropAssign,
    snap: &SnapshotName,
) -> Result<Cmd<'a>, ArgvError> {
    zfs.lit("snapshot")
        .opt("-o", ttl)?
        .end_of_options()
        .arg(snap)
}

/// `$ZFS hold -- <tag> <snap>`. Never `-r`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn hold<'a>(zfs: Cmd<'a>, tag: &HoldTag, snap: &SnapshotName) -> Result<Cmd<'a>, ArgvError> {
    zfs.lit("hold").end_of_options().arg(tag)?.arg(snap)
}

/// `$ZFS create [-o <k>=<v>]… [-o mountpoint=<mp>] -- <ds>`. Never `-p`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn create<'a>(
    zfs: Cmd<'a>,
    props: &[PropAssign],
    mountpoint: Option<&MountpointAssign>,
    ds: &DatasetName,
) -> Result<Cmd<'a>, ArgvError> {
    let mut c = zfs.lit("create");
    for p in props {
        c = c.opt("-o", p)?;
    }
    if let Some(mp) = mountpoint {
        c = c.opt("-o", mp)?;
    }
    c.end_of_options().arg(ds)
}

/// `$ZFS set -- <k>=<v> <ds>`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn set<'a>(zfs: Cmd<'a>, assign: &PropAssign, ds: &DatasetName) -> Result<Cmd<'a>, ArgvError> {
    zfs.lit("set").end_of_options().arg(assign)?.arg(ds)
}

/// `$ZFS inherit -- <k> <ds>`. Never `-r`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn inherit<'a>(zfs: Cmd<'a>, prop: &SetProp, ds: &DatasetName) -> Result<Cmd<'a>, ArgvError> {
    zfs.lit("inherit").end_of_options().arg(prop)?.arg(ds)
}

/// `$ZFS share -- <ds>`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn share<'a>(zfs: Cmd<'a>, ds: &DatasetName) -> Result<Cmd<'a>, ArgvError> {
    zfs.lit("share").end_of_options().arg(ds)
}

/// `$ZFS unshare -- <ds>`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn unshare<'a>(zfs: Cmd<'a>, ds: &DatasetName) -> Result<Cmd<'a>, ArgvError> {
    zfs.lit("unshare").end_of_options().arg(ds)
}

/// `$ZFS unmount -- <ds>`. Never `-f`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn unmount<'a>(zfs: Cmd<'a>, ds: &DatasetName) -> Result<Cmd<'a>, ArgvError> {
    zfs.lit("unmount").end_of_options().arg(ds)
}

/// `$ZFS mount -- <ds>`: one dataset, never `-a`, `-o` or `-O`. Used only
/// for a dataset `zfs.create` made and `zfs create` left unmounted.
///
/// # Errors
///
/// [`ArgvError`].
pub fn mount<'a>(zfs: Cmd<'a>, ds: &DatasetName) -> Result<Cmd<'a>, ArgvError> {
    zfs.lit("mount").end_of_options().arg(ds)
}

/// `$ZFS rollback [-r] -- <snap>`: `-r` only when the caller listed the
/// later snapshots it destroys. Never `-R` or `-f`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn rollback<'a>(
    zfs: Cmd<'a>,
    snap: &SnapshotName,
    destroy_later: bool,
) -> Result<Cmd<'a>, ArgvError> {
    let c = zfs.lit("rollback");
    let c = if destroy_later { c.lit("-r") } else { c };
    c.end_of_options().arg(snap)
}

/// `$ZFS destroy -- <ds>@<snap>`. A [`SnapshotName`] cannot express the `%`
/// range or `,` list syntax, and there is no `-r`, `-R` or `-d`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn destroy_snapshot<'a>(zfs: Cmd<'a>, snap: &SnapshotName) -> Result<Cmd<'a>, ArgvError> {
    zfs.lit("destroy").end_of_options().arg(snap)
}

/// `$ZFS destroy -- <ds>`, with no `-r`: undoing a `zfs.create` that failed
/// after the dataset appeared. It fails on a dataset with children or
/// snapshots, which a fresh one does not have.
///
/// # Errors
///
/// [`ArgvError`].
pub fn destroy_created<'a>(zfs: Cmd<'a>, ds: &DatasetName) -> Result<Cmd<'a>, ArgvError> {
    zfs.lit("destroy").end_of_options().arg(ds)
}

/// `$ZFS destroy -r [-n -v] -- <ds>`. Never `-R` or `-f`. A
/// [`DatasetName`] has no `@`, so this cannot name a snapshot.
///
/// # Errors
///
/// [`ArgvError`].
pub fn destroy_tree<'a>(
    zfs: Cmd<'a>,
    ds: &DatasetName,
    dry_run: bool,
) -> Result<Cmd<'a>, ArgvError> {
    let c = zfs.lits(&["destroy", "-r"]);
    let c = if dry_run { c.lits(&["-n", "-v"]) } else { c };
    c.end_of_options().arg(ds)
}

/// `$ZFS release -- <tag> <snap>`. Never `-r`.
///
/// # Errors
///
/// [`ArgvError`].
pub fn release<'a>(zfs: Cmd<'a>, tag: &HoldTag, snap: &SnapshotName) -> Result<Cmd<'a>, ArgvError> {
    zfs.lit("release").end_of_options().arg(tag)?.arg(snap)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "the source test reads this file by path"
    )]

    use super::*;
    use crate::exec::Program;
    use crate::exec::testing::sh_programs;
    use crate::proto::zfs_ops::{ReadProp, UserProp, ZfsDepthN};

    fn ds(s: &str) -> DatasetName {
        DatasetName::parse(s).unwrap()
    }
    fn snap(s: &str) -> SnapshotName {
        SnapshotName::parse(s).unwrap()
    }
    fn argv(c: &Cmd<'_>) -> Vec<String> {
        c.summary().0
    }

    #[test]
    fn read_argvs() {
        let p = sh_programs();
        let z = || Cmd::new(p.get(Program::Zfs).unwrap());
        assert_eq!(
            argv(&pools(Cmd::new(p.get(Program::Zpool).unwrap()))),
            [
                "list",
                "-Hp",
                "-o",
                "name,size,alloc,free,capacity,health,fragmentation"
            ]
        );
        assert_eq!(
            argv(&list(z(), &ds("tank/a b"), ListDepth::Recursive, ListView::Report).unwrap()),
            [
                "list",
                "-Hp",
                "-t",
                "filesystem,volume",
                "-r",
                "-o",
                "name,used,avail,refer,usedsnap,mountpoint,mounted",
                "--",
                "tank/a b"
            ]
        );
        assert_eq!(
            argv(
                &list(
                    z(),
                    &ds("tank"),
                    ListDepth::Exact(ZfsDepthN::parse(2).unwrap()),
                    ListView::Hierarchy
                )
                .unwrap()
            ),
            [
                "list",
                "-Hp",
                "-t",
                "filesystem,volume",
                "-d",
                "2",
                "-o",
                "name,type,mountpoint,mounted,sharenfs,origin",
                "--",
                "tank"
            ]
        );
        assert_eq!(
            argv(&snapshots(z(), &ds("tank/a"), false).unwrap()),
            [
                "list",
                "-Hp",
                "-t",
                "snapshot",
                "-o",
                "name,userrefs,clones,creation,createtxg",
                "-s",
                "createtxg",
                "-d",
                "1",
                "--",
                "tank/a"
            ]
        );
        assert_eq!(
            argv(&snapshots(z(), &ds("tank/a"), true).unwrap())[8..],
            ["-r", "--", "tank/a"]
        );
        assert_eq!(
            argv(&holds(z(), &[snap("tank/a@x"), snap("tank/a@y z")]).unwrap()),
            ["holds", "-H", "--", "tank/a@x", "tank/a@y z"]
        );
        assert_eq!(
            argv(&diff(z(), &snap("tank/a@golden"), DiffTo::Live(&ds("tank/a"))).unwrap()),
            ["diff", "-H", "-F", "--", "tank/a@golden", "tank/a"]
        );
        assert_eq!(
            argv(
                &diff(
                    z(),
                    &snap("tank/a b@x"),
                    DiffTo::Snapshot(&snap("tank/a b@y z"))
                )
                .unwrap()
            ),
            ["diff", "-H", "-F", "--", "tank/a b@x", "tank/a b@y z"]
        );
        let props = PropList::new(vec![
            PropName::Native(ReadProp::Used),
            PropName::User(UserProp::parse("dredge:ttl").unwrap()),
        ])
        .unwrap();
        assert_eq!(
            argv(&get(z(), &props, &ds("tank/a")).unwrap()),
            [
                "get",
                "-Hp",
                "-o",
                "property,value,source",
                "--",
                "used,dredge:ttl",
                "tank/a"
            ]
        );
        assert_eq!(
            argv(&mount_props(z(), &[ds("tank/a"), ds("tank/a/b c")]).unwrap()),
            [
                "get",
                "-Hp",
                "-o",
                "name,property,value",
                "--",
                "mountpoint,canmount",
                "tank/a",
                "tank/a/b c"
            ]
        );
        assert_eq!(
            argv(&bookmarks(z(), &ds("tank/a")).unwrap()),
            [
                "list",
                "-Hp",
                "-t",
                "bookmark",
                "-o",
                "name,createtxg",
                "-d",
                "1",
                "--",
                "tank/a"
            ]
        );
        assert_eq!(
            argv(&snapshot_row(z(), &snap("tank/a@pre-x")).unwrap()),
            [
                "list",
                "-Hp",
                "-t",
                "snapshot",
                "-o",
                "name,userrefs,clones,creation,createtxg",
                "--",
                "tank/a@pre-x"
            ]
        );
    }

    #[test]
    fn mutating_argvs() {
        let p = sh_programs();
        let z = || Cmd::new(p.get(Program::Zfs).unwrap());
        let a = ds("tank/a");
        let s = snap("tank/a@pre-x-20260101T000000");
        let keep = PropAssign::new(SetProp::parse("dredge:ttl").unwrap(), "14d").unwrap();
        assert_eq!(
            argv(&snapshot(z(), &keep, &s).unwrap()),
            [
                "snapshot",
                "-o",
                "dredge:ttl=14d",
                "--",
                "tank/a@pre-x-20260101T000000"
            ]
        );
        assert_eq!(
            argv(&hold(z(), &HoldTag::parse("hlctrl").unwrap(), &s).unwrap()),
            ["hold", "--", "hlctrl", "tank/a@pre-x-20260101T000000"]
        );
        let weeks = PropAssign::new(SetProp::parse("dredge:ttl").unwrap(), "30w").unwrap();
        assert_eq!(
            argv(&snapshot(z(), &weeks, &s).unwrap()),
            [
                "snapshot",
                "-o",
                "dredge:ttl=30w",
                "--",
                "tank/a@pre-x-20260101T000000"
            ]
        );
        let lz4 = PropAssign::new(SetProp::parse("compression").unwrap(), "lz4").unwrap();
        let ttl = PropAssign::new(SetProp::parse("dredge:ttl").unwrap(), "7d").unwrap();
        let mp = MountpointAssign(MountpointPath::parse("/fast/x y").unwrap());
        assert_eq!(
            argv(&create(z(), &[lz4.clone(), ttl], Some(&mp), &a).unwrap()),
            [
                "create",
                "-o",
                "compression=lz4",
                "-o",
                "dredge:ttl=7d",
                "-o",
                "mountpoint=/fast/x y",
                "--",
                "tank/a"
            ]
        );
        assert_eq!(
            argv(&create(z(), &[], None, &a).unwrap()),
            ["create", "--", "tank/a"]
        );
        assert_eq!(
            argv(&set(z(), &lz4, &a).unwrap()),
            ["set", "--", "compression=lz4", "tank/a"]
        );
        assert_eq!(
            argv(&inherit(z(), &SetProp::parse("atime").unwrap(), &a).unwrap()),
            ["inherit", "--", "atime", "tank/a"]
        );
        assert_eq!(argv(&share(z(), &a).unwrap()), ["share", "--", "tank/a"]);
        assert_eq!(
            argv(&unshare(z(), &a).unwrap()),
            ["unshare", "--", "tank/a"]
        );
        assert_eq!(
            argv(&unmount(z(), &a).unwrap()),
            ["unmount", "--", "tank/a"]
        );
        assert_eq!(argv(&mount(z(), &a).unwrap()), ["mount", "--", "tank/a"]);
        assert_eq!(
            argv(&rollback(z(), &s, false).unwrap()),
            ["rollback", "--", "tank/a@pre-x-20260101T000000"]
        );
        assert_eq!(
            argv(&rollback(z(), &s, true).unwrap()),
            ["rollback", "-r", "--", "tank/a@pre-x-20260101T000000"]
        );
        assert_eq!(
            argv(&destroy_snapshot(z(), &s).unwrap()),
            ["destroy", "--", "tank/a@pre-x-20260101T000000"]
        );
        assert_eq!(
            argv(&destroy_created(z(), &a).unwrap()),
            ["destroy", "--", "tank/a"]
        );
        assert_eq!(
            argv(&destroy_tree(z(), &a, false).unwrap()),
            ["destroy", "-r", "--", "tank/a"]
        );
        assert_eq!(
            argv(&destroy_tree(z(), &a, true).unwrap()),
            ["destroy", "-r", "-n", "-v", "--", "tank/a"]
        );
        assert_eq!(
            argv(&release(z(), &HoldTag::parse("keep").unwrap(), &s).unwrap()),
            ["release", "--", "keep", "tank/a@pre-x-20260101T000000"]
        );
        // `zfs.hold_place` / `zfs.hold_release`: any snapshot name, the fixed
        // tag, never `-r`; a name with a space stays one operand.
        let tag = HoldTag::parse("hlctrl").unwrap();
        for name in ["tank/a@golden", "tank/a@my snap"] {
            let g = snap(name);
            assert_eq!(
                argv(&hold(z(), &tag, &g).unwrap()),
                ["hold", "--", "hlctrl", name]
            );
            assert_eq!(
                argv(&release(z(), &tag, &g).unwrap()),
                ["release", "--", "hlctrl", name]
            );
        }
    }

    /// A value that reaches a pre-`--` position is refused if it could be a
    /// flag; every caller value after `--` is a plain operand.
    #[test]
    fn values_never_become_flags() {
        assert!(PropAssign::new(SetProp::parse("dredge:ttl").unwrap(), "-R").is_err());
        assert!(PropAssign::new(SetProp::parse("compression").unwrap(), "-f").is_err());
        assert!(HoldTag::parse("-r").is_err());
    }

    /// `-R`, `-f`, `-p` (outside `-Hp`) and `-d` (outside `list`) appear
    /// nowhere in this file's non-test source, so no builder can emit them;
    /// `-r` appears only in `destroy_tree` and `rollback`; `-F` (force, for
    /// `rollback` and `receive`) only in `diff`, where it is the file-type
    /// column.
    #[test]
    fn forbidden_flags_are_not_written() {
        let src = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/zfs/args.rs"),
        )
        .unwrap();
        let code = src.split("#[cfg(test)]").next().unwrap();
        for flag in ["\"-R\"", "\"-f\"", "\"-p\"", "\"-Rf\"", "\"-rf\""] {
            assert!(!code.contains(flag), "{flag} is written in args.rs");
        }
        // `-d` only in the list builders (depth), never next to destroy.
        let fns: Vec<&str> = code.split("\npub fn ").skip(1).collect();
        for f in &fns {
            let name = f.split('<').next().unwrap();
            if f.contains("\"-d\"") {
                assert!(
                    ["list", "snapshots", "bookmarks"].contains(&name),
                    "-d in {name}"
                );
            }
            if f.contains("\"-r\"") {
                assert!(
                    ["list", "snapshots", "destroy_tree", "rollback"].contains(&name),
                    "-r in {name}"
                );
            }
            if f.contains("\"-F\"") {
                assert_eq!(name, "diff", "-F in {name}");
            }
        }
        assert!(
            fns.iter().any(|f| f.starts_with("diff<")),
            "the diff builder is checked"
        );
    }
}
