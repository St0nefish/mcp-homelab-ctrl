//! Op tests for §11.7 against a fixture `btrfs` script (the exec module's
//! `Programs::for_tests` exists only under `cfg(test)`, hence in-crate).
//!
//! The script logs its argv, and the real path each `/proc/self/fd/N`
//! argument names, then prints canned output per `<verb>_<subverb>`. The
//! handlers' lock step is not part of these tests (it needs a live
//! connection); [`snapshot_keys`] is tested on its own.

#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]

use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::PathBuf;

use super::*;
use crate::compose::project::ComposeProjectResolver;
use crate::exec::Programs;
use crate::fsops::accounts::AccountDb;
use crate::fsops::resolve::Roots;
use crate::lock::{LockDirs, Locker};
use crate::policy::load::parse_policy;
use crate::proto::error::ErrorKind;
use crate::proto::ops::{LockMode, Platform};
use crate::proto::types::RootName;

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

struct Fx {
    dir: tempfile::TempDir,
    rt: Runtime,
}

impl Fx {
    /// `data/` and `apps/` (a projects root) roots; `data/mnt` exists. The
    /// policy allows both, and blocks `data/mnt/hidden/**` and the
    /// snapshots of `data/mnt/blocksnap`.
    fn new(with_btrfs: bool) -> Option<Fx> {
        Self::new_with(with_btrfs, true)
    }

    /// [`Fx::new`], with or without the policy's `btrfs` section.
    fn new_with(with_btrfs: bool, btrfs_section: bool) -> Option<Fx> {
        let dir = tempfile::tempdir().unwrap();
        let t = dir.path();
        for d in ["data", "data/mnt", "apps", "apps/web", "canned", "bin"] {
            std::fs::DirBuilder::new()
                .mode(0o755)
                .create(t.join(d))
                .unwrap();
        }
        let script = t.join("bin/btrfs");
        let canned = t.join("canned");
        let log = t.join("log");
        // Not `std::fs::write`: see `write_script` (ETXTBSY under parallel tests).
        crate::exec::testing::write_script(
            &script,
            &format!(
                r#"#!/bin/sh
D='{canned}'
L='{log}'
{{ printf 'ARGV'; for a in "$@"; do printf ' [%s]' "$a"; done; printf '\n'; }} >> "$L"
real=""
for a in "$@"; do
  case "$a" in /proc/self/fd/*) real="$(readlink -f "$a")"; printf 'REAL %s\n' "$real" >> "$L" ;; esac
done
k="$1_$2"
b=""
[ -n "$real" ] && b="$(basename "$real")"
if [ -n "$b" ] && [ -f "$D/$k@$b.rc" ]; then
  [ -f "$D/$k@$b.err" ] && cat "$D/$k@$b.err" >&2
  exit "$(cat "$D/$k@$b.rc")"
fi
[ -f "$D/$k.err" ] && cat "$D/$k.err" >&2
if [ -n "$b" ] && [ -f "$D/$k@$b.out" ]; then
  cat "$D/$k@$b.out"
elif [ -f "$D/$k.out" ]; then
  cat "$D/$k.out"
fi
if [ -f "$D/$k.rc" ]; then
  exit "$(cat "$D/$k.rc")"
fi
if [ "$k" = subvolume_snapshot ] || [ "$k" = subvolume_create ]; then
  if [ -f "$D/mk" ]; then
    for last; do :; done
    mkdir "$(readlink -f "$last")"
  fi
fi
if [ "$k" = subvolume_delete ] && [ -f "$D/rm" ]; then
  rm -rf "$(cat "$D/rm")"
fi
exit 0
"#,
                canned = canned.display(),
                log = log.display(),
            ),
        );

        let td = t.display();
        let yaml = format!(
            r#"
version: 1
peer_uid: 4242
roots:
  data:
    path: "{td}/data"
  apps:
    path: "{td}/apps"
    projects: true
  other:
    path: "{td}/canned"
fs:
  allow_paths: ["{td}/data/**", "{td}/apps/**"]
  block_paths: ["{td}/data/mnt/hidden/**", "{td}/data/mnt/blocksnap/.snapshots/**"]
{btrfs}"#,
            btrfs = if btrfs_section {
                format!(
                    "btrfs:\n  subvolumes: [\"{td}/data/mnt\", \"{td}/data/mnt/**\", \"{td}/data/vol1\", \"{td}/data/vol2\", \"{td}/data/vol3/*\", \"{td}/data/.snapshots\", \"{td}/apps/*\"]\n"
                )
            } else {
                String::new()
            },
        );
        let policy = parse_policy(&yaml).expect("fixture policy is valid");
        let roots = match Roots::open(&policy) {
            Ok(r) => r,
            Err((name, e)) => {
                crate::test_require::skip(format!("root {name} did not open ({e})"));
                return None;
            }
        };
        let programs = if with_btrfs {
            Programs::for_tests(
                Platform::Debian,
                &[(Program::Btrfs, script.to_str().unwrap())],
            )
        } else {
            Programs::none(Platform::Debian)
        };
        let rt = Runtime {
            policy,
            digest: "sha256:00".into(),
            policy_path: "/etc/hlctrl/policy.yaml".into(),
            roots,
            accounts: AccountDb::system(),
            projects: Box::new(ComposeProjectResolver::new(Arc::new(Programs::none(
                Platform::Debian,
            )))),
            locker: Locker::new(LockDirs::new(t.join("locks"), t.join("holders"))),
            programs: Arc::new(programs),
            baseline: crate::baseline::store::BaselineStore::system(),
        };
        Some(Fx { dir, rt })
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn mkdir(&self, rel: &str) {
        std::fs::create_dir_all(self.path(rel)).unwrap();
    }

    /// Canned stdout for `<verb> <subverb>`.
    fn out(&self, key: &str, stdout: &str) {
        std::fs::write(self.path(&format!("canned/{key}.out")), stdout).unwrap();
    }

    /// Make `<verb> <subverb>` fail with `rc` and `stderr`.
    fn fail(&self, key: &str, rc: i32, stderr: &str) {
        std::fs::write(self.path(&format!("canned/{key}.rc")), rc.to_string()).unwrap();
        std::fs::write(self.path(&format!("canned/{key}.err")), stderr).unwrap();
    }

    /// The snapshot fixture creates the new directory, as btrfs would.
    fn snapshot_creates(&self) {
        std::fs::write(self.path("canned/mk"), "").unwrap();
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.path("log")).unwrap_or_default()
    }

    fn ran(&self) -> usize {
        self.log().lines().filter(|l| l.starts_with("ARGV")).count()
    }

    /// The real path of this fixture's `rel`.
    fn real(&self, rel: &str) -> String {
        std::fs::canonicalize(self.path(rel))
            .unwrap()
            .display()
            .to_string()
    }
}

fn pref(root: &str, rel: &str) -> PathRef {
    PathRef {
        root: RootName::parse(root).unwrap(),
        rel: RelPath::parse(rel).unwrap(),
    }
}

fn kind_and<T: std::fmt::Debug>(r: Result<T, HelperError>) -> HelperError {
    r.expect_err("the op must refuse")
}

/// A grant confined to no project: the role the path policy judges closed.
fn tenant() -> crate::proto::Role {
    crate::proto::Role::tenant(crate::proto::role::ProjectSet::none())
}

// ---------------------------------------------------------------------------
// Pure pieces
// ---------------------------------------------------------------------------

#[test]
fn timestamps_are_utc_and_fixed_width() {
    for (secs, want) in [
        (0, "19700101T000000"),
        (86_399, "19700101T235959"),
        (951_782_400, "20000229T000000"),
        (1_700_000_000, "20231114T221320"),
        (1_709_164_799, "20240228T235959"),
        (1_709_164_800, "20240229T000000"),
        (4_102_444_800, "21000101T000000"),
        (4_107_542_400, "21000301T000000"),
    ] {
        assert_eq!(utc_stamp(secs), want, "{secs}");
    }
}

#[test]
fn the_snapshot_name_is_pre_slug_timestamp() {
    let slug = PreOpSlug::parse("deploy-web_1.2").unwrap();
    assert_eq!(
        SnapshotLeaf::new(&slug, 1_700_000_000).0,
        "pre-deploy-web_1.2-20231114T221320"
    );
}

#[test]
fn not_a_subvolume_is_recognised_in_both_spellings_only() {
    assert!(says_not_a_subvolume(
        "ERROR: not a subvolume: /proc/self/fd/9\n"
    ));
    assert!(says_not_a_subvolume(
        "ERROR: Not a Btrfs subvolume: Invalid argument"
    ));
    assert!(!says_not_a_subvolume("ERROR: not a btrfs filesystem: /x"));
    assert!(!says_not_a_subvolume(
        "ERROR: cannot access: permission denied"
    ));
}

// ---------------------------------------------------------------------------
// Exact argv
// ---------------------------------------------------------------------------

#[test]
fn argv_of_every_command_shape() {
    let Some(fx) = Fx::new(true) else { return };
    let prog = fx.rt.programs.get(Program::Btrfs).unwrap();
    let a = std::fs::File::open(fx.path("data")).unwrap();
    let b = std::fs::File::open(fx.path("apps")).unwrap();
    let (na, nb) = (a.as_raw_fd(), b.as_raw_fd());
    let fa = format!("/proc/self/fd/{na}");
    let strs = |c: Cmd<'_>| c.summary().0;

    assert_eq!(
        strs(filesystem_show_cmd(prog)),
        ["filesystem", "show", "--raw"]
    );
    assert_eq!(
        strs(usage_cmd(prog, a.as_fd()).unwrap()),
        ["filesystem", "usage", "--raw", "--", fa.as_str()]
    );
    assert_eq!(
        strs(list_cmd(prog, a.as_fd()).unwrap()),
        ["subvolume", "list", "--", fa.as_str()]
    );
    assert_eq!(
        strs(show_cmd(prog, a.as_fd()).unwrap()),
        ["subvolume", "show", "--", fa.as_str()]
    );
    let leaf = SnapshotLeaf::new(&PreOpSlug::parse("x").unwrap(), 0);
    assert_eq!(
        strs(snapshot_cmd(prog, a.as_fd(), b.as_fd(), &leaf).unwrap()),
        [
            "subvolume".to_string(),
            "snapshot".into(),
            "-r".into(),
            "--".into(),
            fa.clone(),
            format!("/proc/self/fd/{nb}/pre-x-19700101T000000"),
        ]
    );
}

#[test]
fn the_snapshot_leaf_is_one_component() {
    let Some(fx) = Fx::new(true) else { return };
    let prog = fx.rt.programs.get(Program::Btrfs).unwrap();
    let a = std::fs::File::open(fx.path("data")).unwrap();
    for bad in ["", ".", "..", "a/b"] {
        let r = snapshot_cmd(prog, a.as_fd(), a.as_fd(), &SnapshotLeaf(bad.into()));
        assert!(
            matches!(
                r,
                Err(ArgvError::NotAComponent { .. } | ArgvError::Empty { .. })
            ),
            "{bad:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// btrfs.filesystems, btrfs.usage
// ---------------------------------------------------------------------------

#[test]
fn filesystems_runs_show_raw_and_parses() {
    let Some(fx) = Fx::new(true) else { return };
    fx.out(
        "filesystem_show",
        "Label: 'pool'  uuid: aa-bb\n\tTotal devices 1 FS bytes used 10\n\
         \tdevid    1 size 100 used 10 path /dev/vdb\n\n",
    );
    let f = filesystems(&fx.rt).unwrap();
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].devices[0].path, "/dev/vdb");
    assert_eq!(fx.log(), "ARGV [filesystem] [show] [--raw]\n");
}

#[test]
fn filesystems_unreadable_output_is_internal_not_a_short_list() {
    let Some(fx) = Fx::new(true) else { return };
    fx.out("filesystem_show", "\tdevid 1 size 1 used 1 path /dev/x\n");
    assert_eq!(kind_and(filesystems(&fx.rt)).kind, ErrorKind::Internal);
}

#[test]
fn every_op_is_unavailable_without_btrfs() {
    let Some(fx) = Fx::new(false) else { return };
    let un = |e: HelperError| {
        assert_eq!(e.kind, ErrorKind::Unavailable);
        assert_eq!(e.data_str("feature"), Some("btrfs"));
    };
    un(kind_and(filesystems(&fx.rt)));
    un(kind_and(usage(
        &fx.rt,
        &BtrfsUsageParams {
            mount: pref("data", "mnt"),
            role: tenant(),
        },
    )));
    un(kind_and(subvolumes(
        &fx.rt,
        &BtrfsSubvolumesParams {
            mount: pref("data", "mnt"),
            role: tenant(),
        },
    )));
    un(kind_and(subvolume_show(
        &fx.rt,
        &BtrfsSubvolumeShowParams {
            path: pref("data", "mnt"),
            role: tenant(),
        },
    )));
    un(kind_and(snapshot(
        &fx.rt,
        &BtrfsSnapshotParams {
            role: crate::proto::Role::Admin,
            subvolume: pref("data", "mnt"),
            slug: PreOpSlug::parse("x").unwrap(),
        },
        0,
    )));
}

#[test]
fn usage_passes_the_resolved_mount_and_parses() {
    let Some(fx) = Fx::new(true) else { return };
    fx.out(
        "filesystem_usage",
        "Overall:\n    Device size:\t\t 100\n    Used:\t\t 40\n    Free (estimated):\t\t 60\t(min: 50)\n\nData,single: Size:1\n",
    );
    let r = usage(
        &fx.rt,
        &BtrfsUsageParams {
            mount: pref("data", "mnt"),
            role: tenant(),
        },
    )
    .unwrap();
    assert_eq!(
        (r.device_size, r.used, r.free_estimated),
        (Some(100), Some(40), Some(60))
    );
    let log = fx.log();
    let lines: Vec<&str> = log.lines().collect();
    assert!(lines[0].starts_with("ARGV [filesystem] [usage] [--raw] [--] [/proc/self/fd/"));
    assert_eq!(lines[1], format!("REAL {}", fx.real("data/mnt")));
}

#[test]
fn usage_refuses_what_the_policy_or_the_filesystem_refuses() {
    let Some(fx) = Fx::new(true) else { return };
    fx.mkdir("data/mnt/hidden");
    std::fs::write(fx.path("data/mnt/file"), b"x").unwrap();
    std::os::unix::fs::symlink(fx.path("data/mnt"), fx.path("data/link")).unwrap();
    let call = |root: &str, rel: &str| {
        usage(
            &fx.rt,
            &BtrfsUsageParams {
                mount: pref(root, rel),
                role: tenant(),
            },
        )
    };
    let e = kind_and(call("data", "mnt/hidden"));
    assert_eq!(
        (e.kind, e.data_str("rule")),
        (ErrorKind::Denied, Some("block_paths"))
    );
    // A root the allow list does not cover: closed fallthrough.
    let e = kind_and(call("other", "bin"));
    assert_eq!(
        (e.kind, e.data_str("rule")),
        (ErrorKind::Denied, Some("allow_paths"))
    );
    let e = kind_and(call("data", "mnt/file"));
    assert_eq!(
        (e.kind, e.data_str("reason")),
        (ErrorKind::Conflict, Some("kind"))
    );
    let e = kind_and(call("data", "link"));
    assert_eq!(
        (e.kind, e.data_str("rule")),
        (ErrorKind::Denied, Some("symlink"))
    );
    assert_eq!(kind_and(call("data", "missing")).kind, ErrorKind::NotFound);
    assert_eq!(fx.ran(), 0, "no refused call reached btrfs");
}

#[test]
fn a_failing_btrfs_is_command_failed_with_its_stderr() {
    let Some(fx) = Fx::new(true) else { return };
    fx.fail("filesystem_usage", 1, "ERROR: not a btrfs filesystem: x\n");
    let e = kind_and(usage(
        &fx.rt,
        &BtrfsUsageParams {
            mount: pref("data", "mnt"),
            role: tenant(),
        },
    ));
    assert_eq!(e.kind, ErrorKind::CommandFailed);
    assert_eq!(
        e.data_str("stderr"),
        Some("ERROR: not a btrfs filesystem: x\n")
    );
}

// ---------------------------------------------------------------------------
// btrfs.subvolume_show
// ---------------------------------------------------------------------------

const SHOW: &str = "@vol/mnt\n\tName: \t\t\tmnt\n\tUUID: \t\t\t1f2e-aa\n\tParent UUID: \t\t-\n\
                    \tSubvolume ID: \t\t256\n\tFlags: \t\t\treadonly\n";

#[test]
fn show_returns_the_properties() {
    let Some(fx) = Fx::new(true) else { return };
    fx.out("subvolume_show", SHOW);
    let i = subvolume_show(
        &fx.rt,
        &BtrfsSubvolumeShowParams {
            path: pref("data", "mnt"),
            role: tenant(),
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(i.uuid, "1f2e-aa");
    assert_eq!(i.parent_uuid, None);
    assert_eq!(i.flags.as_deref(), Some("readonly"));
    assert_eq!(i.subvolume_id, Some(256));
    assert!(
        fx.log()
            .starts_with("ARGV [subvolume] [show] [--] [/proc/self/fd/")
    );
}

#[test]
fn show_is_null_for_a_non_subvolume_and_an_error_for_any_other_failure() {
    let Some(fx) = Fx::new(true) else { return };
    let p = BtrfsSubvolumeShowParams {
        path: pref("data", "mnt"),
        role: tenant(),
    };
    fx.fail(
        "subvolume_show",
        1,
        "ERROR: not a subvolume: /proc/self/fd/9\n",
    );
    assert_eq!(subvolume_show(&fx.rt, &p).unwrap(), None);
    fx.fail("subvolume_show", 1, "ERROR: cannot find root item\n");
    assert_eq!(
        kind_and(subvolume_show(&fx.rt, &p)).kind,
        ErrorKind::CommandFailed
    );
}

#[test]
fn show_of_a_file_is_null_without_running_and_of_a_symlink_is_refused() {
    let Some(fx) = Fx::new(true) else { return };
    std::fs::write(fx.path("data/mnt/file"), b"x").unwrap();
    std::os::unix::fs::symlink(fx.path("data/mnt"), fx.path("data/link")).unwrap();
    let show = |rel: &str| {
        subvolume_show(
            &fx.rt,
            &BtrfsSubvolumeShowParams {
                path: pref("data", rel),
                role: tenant(),
            },
        )
    };
    assert_eq!(show("mnt/file").unwrap(), None);
    assert_eq!(kind_and(show("link")).kind, ErrorKind::Denied);
    fx.mkdir("data/mnt/hidden");
    assert_eq!(kind_and(show("mnt/hidden")).kind, ErrorKind::Denied);
    assert_eq!(fx.ran(), 0);
}

#[test]
fn show_output_without_a_uuid_is_internal() {
    let Some(fx) = Fx::new(true) else { return };
    fx.out("subvolume_show", "x\n\tName: \t\ty\n");
    let e = kind_and(subvolume_show(
        &fx.rt,
        &BtrfsSubvolumeShowParams {
            path: pref("data", "mnt"),
            role: tenant(),
        },
    ));
    assert_eq!(e.kind, ErrorKind::Internal);
}

// ---------------------------------------------------------------------------
// btrfs.subvolumes
// ---------------------------------------------------------------------------

#[test]
fn show_works_under_snapshots_but_the_policy_still_applies() {
    let Some(fx) = Fx::new(true) else { return };
    fx.mkdir("data/mnt/.snapshots/pre-web-1");
    fx.mkdir("data/mnt/blocksnap/.snapshots/pre-web-1");
    fx.out("subvolume_show", SHOW);
    let show = |rel: &str| {
        subvolume_show(
            &fx.rt,
            &BtrfsSubvolumeShowParams {
                path: pref("data", rel),
                role: tenant(),
            },
        )
    };
    assert!(show("mnt/.snapshots/pre-web-1").unwrap().is_some());
    let e = kind_and(show("mnt/blocksnap/.snapshots/pre-web-1"));
    assert_eq!(
        (e.kind, e.data_str("rule")),
        (ErrorKind::Denied, Some("block_paths"))
    );
    // Other ops keep the floor.
    let e = kind_and(usage(
        &fx.rt,
        &BtrfsUsageParams {
            mount: pref("data", "mnt/.snapshots/pre-web-1"),
            role: tenant(),
        },
    ));
    assert_eq!(e.data_str("rule"), Some("snapshot_dir"));
    assert_eq!(fx.ran(), 1);
}

/// `btrfs subvolume show` of the filesystem's top level.
const TOP_SHOW: &str = "/\n\tName: \t\t\t<FS_TREE>\n\tUUID: \t\t\taa\n\tSubvolume ID: \t\t5\n";

fn list_params() -> BtrfsSubvolumesParams {
    BtrfsSubvolumesParams {
        mount: pref("data", "mnt"),
        role: tenant(),
    }
}

#[test]
fn subvolumes_at_the_top_level_are_filtered_by_policy() {
    let Some(fx) = Fx::new(true) else { return };
    fx.out(
        "subvolume_show",
        "/\n\tName: \t\t\t<FS_TREE>\n\tUUID: \t\t\taa-bb\n\tSubvolume ID: \t\t5\n",
    );
    fx.out(
        "subvolume_list",
        "ID 256 gen 5 top level 5 path sub1\n\
         ID 257 gen 6 top level 5 path hidden/x\n\
         ID 258 gen 7 top level 5 path sub two \n\
         ID 259 gen 8 top level 256 path sub1/.snapshots/pre-web-20240101T000000\n",
    );
    let r = subvolumes(&fx.rt, &list_params()).unwrap();
    let rows = &r.subvolumes;
    let paths: Vec<&str> = rows.iter().map(|r| r.rel_path.as_str()).collect();
    // `hidden/x` is under a blocked prefix: dropped and counted. The
    // trailing space of the third name is part of it.
    assert_eq!(
        paths,
        [
            "sub1",
            "sub two ",
            "sub1/.snapshots/pre-web-20240101T000000"
        ]
    );
    assert_eq!((r.hidden, r.unreadable), (1, 0));
    assert_eq!(
        (rows[0].id, rows[0].generation, rows[0].top_level),
        (256, 5, 5)
    );
    let log = fx.log();
    let argvs: Vec<&str> = log.lines().filter(|l| l.starts_with("ARGV")).collect();
    assert!(argvs[0].starts_with("ARGV [subvolume] [show] [--] [/proc/self/fd/"));
    // Not `-o`: that lists direct children only.
    assert!(argvs[1].starts_with("ARGV [subvolume] [list] [--] [/proc/self/fd/"));
}

#[test]
fn grandchildren_and_snapshots_inside_a_snapshots_subvolume_are_listed() {
    let Some(fx) = Fx::new(true) else { return };
    fx.out("subvolume_show", SHOW);
    // `.snapshots` is itself a subvolume (snapper layout), holding the
    // pre-op snapshots, two levels below the mount.
    fx.out(
        "subvolume_list",
        "ID 300 gen 1 top level 256 path .snapshots\n\
         ID 301 gen 2 top level 300 path .snapshots/pre-web-20240101T000000\n\
         ID 302 gen 3 top level 300 path .snapshots/pre-web-20240102T000000\n\
         ID 303 gen 4 top level 256 path a\n\
         ID 304 gen 5 top level 303 path a/b\n\
         ID 305 gen 6 top level 304 path a/b/c\n",
    );
    let r = subvolumes(&fx.rt, &list_params()).unwrap();
    let paths: Vec<&str> = r.subvolumes.iter().map(|s| s.rel_path.as_str()).collect();
    assert_eq!(
        paths,
        [
            ".snapshots",
            ".snapshots/pre-web-20240101T000000",
            ".snapshots/pre-web-20240102T000000",
            "a",
            "a/b",
            "a/b/c"
        ]
    );
    assert_eq!((r.hidden, r.unreadable), (0, 0));
}

#[test]
fn a_non_utf8_row_is_counted_not_listed() {
    let Some(fx) = Fx::new(true) else { return };
    fx.out("subvolume_show", TOP_SHOW);
    let mut out = b"ID 1 gen 1 top level 5 path ok\n".to_vec();
    out.extend_from_slice(b"ID 2 gen 1 top level 5 path bad\xff\n");
    std::fs::write(fx.path("canned/subvolume_list.out"), out).unwrap();
    let r = subvolumes(&fx.rt, &list_params()).unwrap();
    assert_eq!(r.subvolumes.len(), 1);
    assert_eq!((r.hidden, r.unreadable), (0, 1));
}

#[test]
fn subvolumes_below_a_mounted_subvolume_are_relative_to_the_mount() {
    let Some(fx) = Fx::new(true) else { return };
    fx.out("subvolume_show", SHOW);
    fx.out(
        "subvolume_list",
        "ID 300 gen 1 top level 256 path a\n\
         ID 301 gen 1 top level 256 path hidden/b\n\
         ID 302 gen 1 top level 300 path a/b c\n",
    );
    let r = subvolumes(&fx.rt, &list_params()).unwrap();
    let paths: Vec<&str> = r.subvolumes.iter().map(|r| r.rel_path.as_str()).collect();
    assert_eq!(paths, ["a", "a/b c"]);
    assert_eq!(r.hidden, 1);
}

#[test]
fn an_unreadable_row_refuses_the_listing() {
    let Some(fx) = Fx::new(true) else { return };
    fx.out("subvolume_show", TOP_SHOW);
    fx.out(
        "subvolume_list",
        "ID 1 gen 1 top level 5 path a\nWARNING: x\n",
    );
    assert_eq!(
        kind_and(subvolumes(&fx.rt, &list_params())).kind,
        ErrorKind::Internal
    );
}

#[test]
fn a_mount_that_is_not_a_subvolume_is_refused() {
    let Some(fx) = Fx::new(true) else { return };
    fx.fail("subvolume_show", 1, "ERROR: not a subvolume: x\n");
    let e = kind_and(subvolumes(&fx.rt, &list_params()));
    assert_eq!(
        (e.kind, e.data_str("reason")),
        (ErrorKind::Conflict, Some("kind"))
    );
    assert_eq!(fx.ran(), 1, "list was not attempted");
}

#[test]
fn subvolumes_refuses_a_blocked_or_missing_mount() {
    let Some(fx) = Fx::new(true) else { return };
    fx.mkdir("data/mnt/hidden");
    let call = |rel: &str| {
        subvolumes(
            &fx.rt,
            &BtrfsSubvolumesParams {
                mount: pref("data", rel),
                role: tenant(),
            },
        )
    };
    assert_eq!(kind_and(call("mnt/hidden")).kind, ErrorKind::Denied);
    assert_eq!(kind_and(call("nope")).kind, ErrorKind::NotFound);
    assert_eq!(fx.ran(), 0);
}

// ---------------------------------------------------------------------------
// btrfs.snapshot
// ---------------------------------------------------------------------------

fn snap_params(root: &str, rel: &str) -> BtrfsSnapshotParams {
    BtrfsSnapshotParams {
        role: crate::proto::Role::Admin,
        subvolume: pref(root, rel),
        slug: PreOpSlug::parse("web").unwrap(),
    }
}

const T: u64 = 1_700_000_000;
const LEAF: &str = "pre-web-20231114T221320";

#[test]
fn snapshot_is_read_only_into_snapshots_with_the_composed_name() {
    let Some(fx) = Fx::new(true) else { return };
    fx.mkdir("data/mnt/.snapshots");
    fx.snapshot_creates();
    let r = snapshot(&fx.rt, &snap_params("data", "mnt"), T).unwrap();
    assert_eq!(r.snapshot, pref("data", &format!("mnt/.snapshots/{LEAF}")));
    assert_eq!(r.before, None);
    assert!(r.after.is_some(), "the new snapshot is described");

    let log = fx.log();
    let lines: Vec<&str> = log.lines().collect();
    assert!(lines[0].starts_with("ARGV [subvolume] [snapshot] [-r] [--] [/proc/self/fd/"));
    // The destination is `<fd of .snapshots>/<name>`, and both fds are the
    // directories the helper resolved.
    assert!(lines[0].ends_with(&format!("/{LEAF}]")), "{}", lines[0]);
    assert_eq!(lines[1], format!("REAL {}", fx.real("data/mnt")));
    assert_eq!(
        lines[2],
        format!("REAL {}/.snapshots/{LEAF}", fx.real("data/mnt"))
    );
}

#[test]
fn snapshot_takes_the_project_key_under_a_projects_root_only() {
    let Some(fx) = Fx::new(true) else { return };
    let keys = snapshot_keys(&fx.rt, &snap_params("apps", "web/sub")).unwrap();
    let held: Vec<_> = keys
        .iter()
        .map(|(t, m)| (t.name().to_string(), m))
        .collect();
    assert_eq!(held, [("web".to_string(), LockMode::Ex)]);
    assert!(
        snapshot_keys(&fx.rt, &snap_params("data", "mnt"))
            .unwrap()
            .is_empty()
    );
    // And a refused path takes no keys: it is refused first.
    fx.mkdir("data/mnt/hidden");
    assert_eq!(
        kind_and(snapshot_keys(&fx.rt, &snap_params("data", "mnt/hidden"))).kind,
        ErrorKind::Denied
    );
}

#[test]
fn snapshot_needs_an_existing_real_snapshots_directory() {
    let Some(fx) = Fx::new(true) else { return };
    // Absent.
    let e = kind_and(snapshot(&fx.rt, &snap_params("data", "mnt"), T));
    assert_eq!(e.kind, ErrorKind::NotFound);
    // A symlink to a directory.
    fx.mkdir("data/elsewhere");
    std::os::unix::fs::symlink(fx.path("data/elsewhere"), fx.path("data/mnt/.snapshots")).unwrap();
    let e = kind_and(snapshot(&fx.rt, &snap_params("data", "mnt"), T));
    assert_eq!(
        (e.kind, e.data_str("rule")),
        (ErrorKind::Denied, Some("symlink"))
    );
    std::fs::remove_file(fx.path("data/mnt/.snapshots")).unwrap();
    // A file.
    std::fs::write(fx.path("data/mnt/.snapshots"), b"x").unwrap();
    let e = kind_and(snapshot(&fx.rt, &snap_params("data", "mnt"), T));
    assert!(
        matches!(
            e.kind,
            ErrorKind::Conflict | ErrorKind::NotFound | ErrorKind::Denied | ErrorKind::Io
        ),
        "{e:?}"
    );
    assert_eq!(fx.ran(), 0, "btrfs never ran, and nothing was created");
    assert!(!fx.path("data/elsewhere").join(LEAF).exists());
}

#[test]
fn snapshot_refuses_an_existing_name() {
    let Some(fx) = Fx::new(true) else { return };
    fx.mkdir(&format!("data/mnt/.snapshots/{LEAF}"));
    let e = kind_and(snapshot(&fx.rt, &snap_params("data", "mnt"), T));
    assert_eq!(
        (e.kind, e.data_str("reason")),
        (ErrorKind::Conflict, Some("exists"))
    );
    assert_eq!(fx.ran(), 0);
}

#[test]
fn snapshot_refuses_a_source_that_is_not_a_plain_directory() {
    let Some(fx) = Fx::new(true) else { return };
    fx.mkdir("data/mnt/.snapshots");
    std::fs::write(fx.path("data/file"), b"x").unwrap();
    std::os::unix::fs::symlink(fx.path("data/mnt"), fx.path("data/link")).unwrap();
    let e = kind_and(snapshot(&fx.rt, &snap_params("data", "file"), T));
    assert_eq!(
        (e.kind, e.data_str("reason")),
        (ErrorKind::Conflict, Some("kind"))
    );
    let e = kind_and(snapshot(&fx.rt, &snap_params("data", "link"), T));
    assert_eq!(
        (e.kind, e.data_str("rule")),
        (ErrorKind::Denied, Some("symlink"))
    );
    assert_eq!(
        kind_and(snapshot(&fx.rt, &snap_params("data", "gone"), T)).kind,
        ErrorKind::NotFound
    );
    assert_eq!(fx.ran(), 0);
}

#[test]
fn snapshot_must_be_allowed_for_the_source_and_the_new_path() {
    let Some(fx) = Fx::new(true) else { return };
    fx.mkdir("data/mnt/hidden/.snapshots");
    fx.mkdir("data/mnt/blocksnap/.snapshots");
    fx.mkdir("canned/sv/.snapshots");
    // Source blocked.
    let e = kind_and(snapshot(&fx.rt, &snap_params("data", "mnt/hidden"), T));
    assert_eq!(
        (e.kind, e.data_str("rule")),
        (ErrorKind::Denied, Some("block_paths"))
    );
    // Source allowed, the new path blocked.
    let e = kind_and(snapshot(&fx.rt, &snap_params("data", "mnt/blocksnap"), T));
    assert_eq!(
        (e.kind, e.data_str("rule")),
        (ErrorKind::Denied, Some("block_paths"))
    );
    // A tenant's source under a root no allow entry covers (an admin's is
    // `admin_snapshots_a_subvolume_no_allow_entry_covers`).
    let mut tenant_params = snap_params("other", "sv");
    tenant_params.role = tenant();
    let e = kind_and(snapshot(&fx.rt, &tenant_params, T));
    assert_eq!(
        (e.kind, e.data_str("rule")),
        (ErrorKind::Denied, Some("allow_paths"))
    );
    assert_eq!(fx.ran(), 0);
}

/// An admin's pre-op snapshot of a subvolume in a root no `fs.allow_paths`
/// entry covers: the subvolume is looked up and the snapshot taken (the
/// write's tool asks the owner first). A tenant's lookup there is refused.
/// A block does not refuse an admin's lookup, which is an identity fact.
#[test]
fn admin_snapshots_a_subvolume_no_allow_entry_covers() {
    let Some(fx) = Fx::new(true) else { return };
    fx.mkdir("canned/sv/.snapshots");
    fx.out("subvolume_show", SHOW);
    fx.snapshot_creates();
    let show = |rel: &str, role: crate::proto::Role| {
        subvolume_show(
            &fx.rt,
            &BtrfsSubvolumeShowParams {
                path: pref("other", rel),
                role,
            },
        )
    };
    let e = kind_and(show("sv", tenant()));
    assert_eq!(
        (e.kind, e.data_str("rule")),
        (ErrorKind::Denied, Some("allow_paths"))
    );
    assert!(show("sv", crate::proto::Role::Admin).unwrap().is_some());
    let r = snapshot(&fx.rt, &snap_params("other", "sv"), T).unwrap();
    assert_eq!(r.snapshot, pref("other", &format!("sv/.snapshots/{LEAF}")));

    fx.mkdir("data/mnt/blocksnap/.snapshots");
    let shown = subvolume_show(
        &fx.rt,
        &BtrfsSubvolumeShowParams {
            path: pref("data", "mnt/blocksnap/.snapshots"),
            role: crate::proto::Role::Admin,
        },
    );
    assert!(shown.unwrap().is_some());
}

/// `btrfs.subvolume_show` is a storage identity lookup: no `fs.block_paths`
/// entry refuses an admin's (`data/mnt/hidden/**` here), while a tenant's
/// stays refused by it and an admin's other ops under the block (usage, a
/// snapshot) stay refused too.
#[test]
fn a_block_never_refuses_an_admins_subvolume_show() {
    let Some(fx) = Fx::new(true) else { return };
    fx.mkdir("data/mnt/hidden/sv");
    fx.out("subvolume_show", SHOW);
    let show = |role: crate::proto::Role| {
        subvolume_show(
            &fx.rt,
            &BtrfsSubvolumeShowParams {
                path: pref("data", "mnt/hidden/sv"),
                role,
            },
        )
    };
    let i = show(crate::proto::Role::Admin).unwrap().unwrap();
    assert_eq!(i.uuid, "1f2e-aa");

    let e = kind_and(show(tenant()));
    assert_eq!(
        (e.kind, e.data_str("rule")),
        (ErrorKind::Denied, Some("block_paths"))
    );
    let e = kind_and(usage(
        &fx.rt,
        &BtrfsUsageParams {
            mount: pref("data", "mnt/hidden/sv"),
            role: crate::proto::Role::Admin,
        },
    ));
    assert_eq!(
        (e.kind, e.data_str("rule")),
        (ErrorKind::Denied, Some("block_paths"))
    );
    let e = kind_and(snapshot(&fx.rt, &snap_params("data", "mnt/hidden/sv"), T));
    assert_eq!(
        (e.kind, e.data_str("rule")),
        (ErrorKind::Denied, Some("block_paths"))
    );
}

/// An admin's usage and listing of a mount no `fs.allow_paths` entry
/// covers; a tenant's are refused.
#[test]
fn admin_reads_a_mount_no_allow_entry_covers() {
    let Some(fx) = Fx::new(true) else { return };
    fx.mkdir("canned/sv");
    fx.out(
        "filesystem_usage",
        "Overall:\n    Device size:\t\t 100\n    Used:\t\t 40\n    Free (estimated):\t\t 60\t(min: 50)\n",
    );
    fx.out("subvolume_show", TOP_SHOW);
    fx.out("subvolume_list", "ID 256 gen 5 top level 5 path a\n");
    let usage_as = |role| {
        usage(
            &fx.rt,
            &BtrfsUsageParams {
                mount: pref("other", "sv"),
                role,
            },
        )
    };
    let list_as = |role| {
        subvolumes(
            &fx.rt,
            &BtrfsSubvolumesParams {
                mount: pref("other", "sv"),
                role,
            },
        )
    };
    for e in [kind_and(usage_as(tenant())), kind_and(list_as(tenant()))] {
        assert_eq!(
            (e.kind, e.data_str("rule")),
            (ErrorKind::Denied, Some("allow_paths"))
        );
    }
    assert_eq!(fx.ran(), 0);
    assert_eq!(
        usage_as(crate::proto::Role::Admin).unwrap().device_size,
        Some(100)
    );
    let listed = list_as(crate::proto::Role::Admin).unwrap();
    let rows: Vec<&str> = listed
        .subvolumes
        .iter()
        .map(|s| s.rel_path.as_str())
        .collect();
    assert_eq!((rows, listed.hidden), (vec!["a"], 0));
}

#[test]
fn a_failed_snapshot_reports_btrfs_stderr_and_returns_no_path() {
    let Some(fx) = Fx::new(true) else { return };
    fx.mkdir("data/mnt/.snapshots");
    fx.fail("subvolume_snapshot", 1, "ERROR: not a subvolume: x\n");
    let e = kind_and(snapshot(&fx.rt, &snap_params("data", "mnt"), T));
    assert_eq!(e.kind, ErrorKind::CommandFailed);
    assert_eq!(e.data_str("exit_code"), None);
    assert_eq!(e.data_str("stderr"), Some("ERROR: not a subvolume: x\n"));
}

#[test]
fn a_hostile_name_cannot_reach_argv() {
    // The slug type refuses what could change the argv shape; the leaf and
    // every path are fds, so there is no other caller string.
    for bad in ["../x", "a b", "-r", "x;y", "a/b", "$(x)", "x\n"] {
        assert!(PreOpSlug::parse(bad).is_err(), "{bad:?}");
    }
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

#[test]
fn every_btrfs_op_is_registered() {
    let Some(fx) = Fx::new(true) else { return };
    let rt = Arc::new(fx.rt);
    let mut d = Dispatcher::new();
    register(&mut d, &rt);
    let got: std::collections::BTreeSet<_> = d.methods().collect();
    let want: std::collections::BTreeSet<_> = [
        crate::proto::Method::BtrfsFilesystems,
        crate::proto::Method::BtrfsUsage,
        crate::proto::Method::BtrfsSubvolumes,
        crate::proto::Method::BtrfsSubvolumeShow,
        crate::proto::Method::BtrfsSnapshot,
        crate::proto::Method::BtrfsSnapshots,
        crate::proto::Method::BtrfsSubvolumeCreate,
        crate::proto::Method::BtrfsDestroyPreflight,
        crate::proto::Method::BtrfsSubvolumeDelete,
        crate::proto::Method::BtrfsSnapshotDelete,
    ]
    .into_iter()
    .collect();
    assert_eq!(got, want);
}

// ---------------------------------------------------------------------------
// Subvolume create, delete, snapshots: fixtures
// ---------------------------------------------------------------------------
//
// The `btrfs` output below is fixture text in the formats the btrfs-progs
// man pages document (`btrfs-subvolume(8)`), not output captured from a live
// filesystem: none can be made here. `data` is reached through a btrfs
// mount of `@vol` (device 0:42), so `data/mnt` is `@vol/mnt` from the top
// level.

const SUB_UUID: &str = "11111111-aaaa-bbbb-cccc-000000000300";
const SNAP_UUID: &str = "11111111-aaaa-bbbb-cccc-000000000301";

fn show_block(fs_path: &str, uuid: &str, parent: &str, id: u64, flags: &str) -> String {
    format!(
        "{fs_path}\n\tName: \t\t\tx\n\tUUID: \t\t\t{uuid}\n\tParent UUID: \t\t{parent}\n\
         \tReceived UUID: \t\t-\n\tCreation time: \t\t2024-01-01 00:00:00 +0000\n\
         \tSubvolume ID: \t\t{id}\n\tGeneration: \t\t10\n\tGen at creation: \t10\n\
         \tParent ID: \t\t257\n\tTop level ID: \t\t257\n\tFlags: \t\t\t{flags}\n\
         \tSnapshot(s):\n"
    )
}

/// The fixture as a [`BtrfsEnv`], with a `/proc` stand-in.
struct Bx {
    dir: tempfile::TempDir,
    env: BtrfsEnv,
}

impl Bx {
    fn new() -> Option<Bx> {
        Self::with_policy(true)
    }

    fn with_policy(btrfs_section: bool) -> Option<Bx> {
        let Fx { dir, rt } = Fx::new_with(true, btrfs_section)?;
        let proc = dir.path().join("proc");
        std::fs::create_dir_all(proc.join("self/ns")).unwrap();
        std::fs::write(proc.join("self/ns/mnt"), b"").unwrap();
        let bx = Bx {
            env: BtrfsEnv {
                rt: Arc::new(rt),
                proc_base: proc.display().to_string(),
                containers: Arc::new(crate::zfs::holders::NoContainers),
                max_pids: 64,
            },
            dir,
        };
        bx.mounts("");
        // A plain subvolume, not the default, with nothing below it.
        bx.out(
            "subvolume_show@mnt",
            &show_block("@vol/mnt", SUB_UUID, "-", 300, "-"),
        );
        bx.out("subvolume_get-default", "ID 5 (FS_TREE)\n");
        bx.out("subvolume_list", "");
        Some(bx)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn real(&self, rel: &str) -> String {
        std::fs::canonicalize(self.path(rel))
            .unwrap()
            .display()
            .to_string()
    }

    fn mkdir(&self, rel: &str) {
        std::fs::create_dir_all(self.path(rel)).unwrap();
    }

    fn out(&self, key: &str, stdout: &str) {
        std::fs::write(self.path(&format!("canned/{key}.out")), stdout).unwrap();
    }

    fn fail(&self, key: &str, rc: i32, stderr: &str) {
        std::fs::write(self.path(&format!("canned/{key}.rc")), rc.to_string()).unwrap();
        std::fs::write(self.path(&format!("canned/{key}.err")), stderr).unwrap();
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.path("log")).unwrap_or_default()
    }

    fn argvs(&self) -> Vec<String> {
        self.log()
            .lines()
            .filter(|l| l.starts_with("ARGV"))
            .map(str::to_string)
            .collect()
    }

    /// The helper's mount table: `/` on ext4, `data` and `apps` reached
    /// through btrfs mounts of `@vol` and `@apps`, and `extra` rows.
    fn mounts(&self, extra: &str) {
        let enc = crate::zfs::mountinfo::encode_octal;
        let s = format!(
            "22 1 0:30 / / rw - ext4 /dev/vda rw\n\
             30 22 0:42 /@vol {} rw,relatime shared:2 - btrfs /dev/vdb rw,subvol=/@vol\n\
             31 22 0:42 /@apps {} rw,relatime shared:3 - btrfs /dev/vdb rw,subvol=/@apps\n\
             {extra}",
            enc(&self.real("data")),
            enc(&self.real("apps")),
        );
        std::fs::write(self.path("proc/self/mountinfo"), s).unwrap();
    }

    /// A process `pid` in its own mount namespace with table `mountinfo`.
    fn process(&self, pid: u32, comm: &str, mountinfo: &str) {
        let base = self.path(&format!("proc/{pid}"));
        std::fs::create_dir_all(base.join("ns")).unwrap();
        std::fs::write(base.join("ns/mnt"), b"").unwrap();
        std::fs::write(base.join("comm"), format!("{comm}\n")).unwrap();
        std::fs::write(base.join("mountinfo"), mountinfo).unwrap();
    }
}

fn sub(root: &str, rel: &str) -> BtrfsSubvolumeParams {
    BtrfsSubvolumeParams {
        role: crate::proto::Role::Admin,
        subvolume: pref(root, rel),
    }
}

fn pre(root: &str, rel: &str) -> BtrfsDestroyPreflightParams {
    BtrfsDestroyPreflightParams {
        role: crate::proto::Role::Admin,
        subvolume: pref(root, rel),
        report_uninspected: false,
    }
}

// ---------------------------------------------------------------------------
// argv of the new shapes
// ---------------------------------------------------------------------------

#[test]
fn argv_of_the_subvolume_commands() {
    let Some(fx) = Fx::new(true) else { return };
    let prog = fx.rt.programs.get(Program::Btrfs).unwrap();
    let a = std::fs::File::open(fx.path("data")).unwrap();
    let fa = format!("/proc/self/fd/{}", a.as_raw_fd());
    let strs = |c: Cmd<'_>| c.summary().0;
    assert_eq!(
        strs(create_cmd(prog, a.as_fd(), &Leaf("vol".into())).unwrap()),
        [
            "subvolume".to_string(),
            "create".into(),
            "--".into(),
            format!("{fa}/vol")
        ]
    );
    assert_eq!(
        strs(get_default_cmd(prog, a.as_fd()).unwrap()),
        ["subvolume", "get-default", fa.as_str()]
    );
    assert_eq!(
        strs(delete_cmd(prog, a.as_fd(), &Leaf("vol".into())).unwrap()),
        [
            "subvolume".to_string(),
            "delete".into(),
            "--commit-after".into(),
            "--".into(),
            format!("{fa}/vol")
        ]
    );
    for bad in ["", ".", "..", "a/b"] {
        assert!(
            create_cmd(prog, a.as_fd(), &Leaf(bad.into())).is_err(),
            "{bad:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// btrfs.subvolume_create
// ---------------------------------------------------------------------------

#[test]
fn create_makes_the_subvolume_and_its_snapshots_directory() {
    let Some(bx) = Bx::new() else { return };
    std::fs::write(bx.path("canned/mk"), "").unwrap();
    bx.out(
        "subvolume_show@vol1",
        &show_block("@vol/vol1", SUB_UUID, "-", 310, "-"),
    );
    let r = subvolume_create(&bx.env, &sub("data", "vol1")).unwrap();
    assert_eq!(r.subvolume, pref("data", "vol1"));
    assert_eq!(r.subvolume_id, Some(310));
    assert_eq!(r.uuid.as_deref(), Some(SUB_UUID));
    assert_eq!(r.snapshot_dir, pref("data", "vol1/.snapshots"));
    assert!(r.after.is_some());
    let meta = std::fs::metadata(bx.path("data/vol1/.snapshots")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(meta.permissions().mode() & 0o7777, 0o700);
    let argvs = bx.argvs();
    assert!(
        argvs[0].starts_with("ARGV [subvolume] [create] [--] [/proc/self/fd/"),
        "{}",
        argvs[0]
    );
    assert!(argvs[0].ends_with("/vol1]"), "{}", argvs[0]);
    // The new entry is made inside the parent the helper resolved.
    assert!(
        bx.log()
            .contains(&format!("REAL {}/vol1\n", bx.real("data")))
    );
    assert!(argvs[1].starts_with("ARGV [subvolume] [show] [--]"));
}

#[test]
fn create_refuses_before_running_btrfs() {
    let Some(bx) = Bx::new() else { return };
    bx.mkdir("data/vol2");
    let reason = |e: HelperError| (e.kind, e.data_str("reason").map(str::to_string));
    // An existing name.
    assert_eq!(
        reason(kind_and(subvolume_create(&bx.env, &sub("data", "vol2")))),
        (ErrorKind::Conflict, Some("exists".into()))
    );
    // `.snapshots` is reserved.
    assert_eq!(
        kind_and(subvolume_create(&bx.env, &sub("data", "mnt/.snapshots"))).kind,
        ErrorKind::Denied,
        "the floor refuses a path under .snapshots"
    );
    // Outside `btrfs.subvolumes`.
    let e = kind_and(subvolume_create(&bx.env, &sub("data", "other")));
    assert_eq!(e.kind, ErrorKind::Denied);
    assert_eq!(e.data_str("rule"), Some("btrfs_subvolumes"));
    // A missing parent: never `-p`.
    assert_eq!(
        kind_and(subvolume_create(&bx.env, &sub("data", "vol3/child"))).kind,
        ErrorKind::NotFound
    );
    assert!(bx.argvs().is_empty(), "{}", bx.log());

    // No `btrfs` section: nothing is created anywhere.
    let Some(bare) = Bx::with_policy(false) else {
        return;
    };
    let e = kind_and(subvolume_create(&bare.env, &sub("data", "vol1")));
    assert_eq!(e.data_str("rule"), Some("btrfs_subvolumes"));
    assert!(bare.argvs().is_empty());
}

#[test]
fn a_subvolume_cannot_be_called_snapshots() {
    let Some(bx) = Bx::new() else { return };
    // `data/.snapshots` is allowed, so the name rule is what refuses it.
    let e = kind_and(subvolume_create(&bx.env, &sub("data", ".snapshots")));
    assert!(
        matches!(e.kind, ErrorKind::InvalidInput | ErrorKind::Denied),
        "{e:?}"
    );
    assert!(bx.argvs().is_empty());
}

#[test]
fn a_failed_create_is_command_failed_and_makes_no_snapshots_directory() {
    let Some(bx) = Bx::new() else { return };
    bx.fail("subvolume_create", 1, "ERROR: cannot create subvolume\n");
    let e = kind_and(subvolume_create(&bx.env, &sub("data", "vol1")));
    assert_eq!(e.kind, ErrorKind::CommandFailed);
    assert!(!bx.path("data/vol1").exists());
}

// ---------------------------------------------------------------------------
// btrfs.destroy_preflight
// ---------------------------------------------------------------------------

#[test]
fn a_free_subvolume_has_no_blockers() {
    let Some(bx) = Bx::new() else { return };
    let c = destroy_preflight(&bx.env, &pre("data", "mnt")).unwrap();
    assert_eq!(c.subvolume_id, 300);
    assert_eq!(c.uuid, SUB_UUID);
    assert_eq!(c.fs_path, "@vol/mnt");
    assert!(c.blockers.is_empty(), "{:?}", c.blockers);
    assert!(!c.containers_known);
    // Read-only: show, get-default and list, nothing else.
    let argvs = bx.argvs();
    assert_eq!(argvs.len(), 3, "{argvs:?}");
    assert!(argvs[0].starts_with("ARGV [subvolume] [show] [--]"));
    assert!(argvs[1].starts_with("ARGV [subvolume] [get-default] [/proc/self/fd/"));
    assert!(argvs[2].starts_with("ARGV [subvolume] [list] [--]"));
}

#[test]
fn nested_subvolumes_and_snapshots_block_and_are_named() {
    let Some(bx) = Bx::new() else { return };
    bx.out(
        "subvolume_list",
        "ID 301 gen 11 top level 300 path .snapshots/pre-web-20240101T000000\n\
         ID 302 gen 12 top level 300 path inner\n",
    );
    let c = destroy_preflight(&bx.env, &pre("data", "mnt")).unwrap();
    assert_eq!(c.snapshots, ["pre-web-20240101T000000"]);
    assert_eq!(
        c.blockers,
        [
            BtrfsBlocker::NestedSubvolume {
                path: ".snapshots/pre-web-20240101T000000".into(),
                subvolume_id: 301
            },
            BtrfsBlocker::NestedSubvolume {
                path: "inner".into(),
                subvolume_id: 302
            },
        ],
        "the listing holds only what is below the subvolume"
    );
}

#[test]
fn the_top_level_and_the_default_subvolume_block() {
    let Some(bx) = Bx::new() else { return };
    bx.out(
        "subvolume_get-default",
        "ID 300 gen 10 top level 257 path @vol/mnt\n",
    );
    let c = destroy_preflight(&bx.env, &pre("data", "mnt")).unwrap();
    assert_eq!(c.blockers, [BtrfsBlocker::DefaultSubvolume]);

    bx.out(
        "subvolume_show@mnt",
        &show_block("/", SUB_UUID, "-", 5, "-"),
    );
    bx.out("subvolume_get-default", "ID 5 (FS_TREE)\n");
    let c = destroy_preflight(&bx.env, &pre("data", "mnt")).unwrap();
    assert!(
        c.blockers.contains(&BtrfsBlocker::TopLevel),
        "{:?}",
        c.blockers
    );
    assert!(c.blockers.contains(&BtrfsBlocker::DefaultSubvolume));
}

#[test]
fn a_mounted_subvolume_blocks() {
    let Some(bx) = Bx::new() else { return };
    bx.mounts("40 22 0:42 /@vol/mnt /srv/web rw,relatime - btrfs /dev/vdb rw,subvol=/@vol/mnt\n");
    let c = destroy_preflight(&bx.env, &pre("data", "mnt")).unwrap();
    assert_eq!(
        c.blockers,
        [BtrfsBlocker::Mounted {
            mount_point: "/srv/web".into(),
            root: "/@vol/mnt".into()
        }]
    );
}

#[test]
fn a_path_not_on_btrfs_is_a_conflict() {
    let Some(bx) = Bx::new() else { return };
    // `data` reached through ext4 only.
    std::fs::write(
        bx.path("proc/self/mountinfo"),
        "22 1 0:30 / / rw - ext4 /dev/vda rw\n",
    )
    .unwrap();
    let e = kind_and(destroy_preflight(&bx.env, &pre("data", "mnt")));
    assert_eq!(e.kind, ErrorKind::Conflict);
    assert_eq!(e.data_str("reason"), Some("not_btrfs"));
}

#[test]
fn a_namespace_mount_and_an_open_process_block() {
    let Some(bx) = Bx::new() else { return };
    bx.process(
        200,
        "nginx",
        "50 49 0:42 /@vol/mnt/html /usr/share/nginx/html rw - btrfs /dev/vdb rw\n",
    );
    // A process whose working directory is in the subvolume.
    bx.process(300, "sh", "");
    std::os::unix::fs::symlink(bx.path("data/mnt"), bx.path("proc/300/cwd")).unwrap();
    let c = destroy_preflight(&bx.env, &pre("data", "mnt")).unwrap();
    assert_eq!(
        c.blockers
            .iter()
            .find(|b| matches!(b, BtrfsBlocker::NamespaceMount { .. })),
        Some(&BtrfsBlocker::NamespaceMount {
            pid: 200,
            comm: "nginx".into(),
            mnt_ns: std::fs::metadata(bx.path("proc/200/ns/mnt")).unwrap().ino(),
            container: None
        })
    );
    assert!(
        c.blockers.contains(&BtrfsBlocker::OpenReference {
            pid: 300,
            comm: "sh".into(),
            container: None
        }),
        "{:?}",
        c.blockers
    );
}

/// A process the kernel refuses an entry of fails the check, named; with
/// `report_uninspected` the preflight lists it and still finds the holder
/// after it. The delete always refuses.
#[test]
fn a_refused_process_is_named_and_reported_only_when_asked() {
    for what in ["ns/mnt", "mountinfo", "cwd", "root", "exe"] {
        let Some(bx) = Bx::new() else { return };
        bx.process(200, "fuse-overlayfs", "");
        crate::zfs::test_support::refuse(&bx.path("proc/200"), what);
        bx.process(300, "sh", "");
        std::os::unix::fs::symlink(bx.path("data/mnt"), bx.path("proc/300/cwd")).unwrap();
        let mut p = pre("data", "mnt");
        let named = |e: HelperError| {
            assert_eq!(e.kind, ErrorKind::Io, "{what}: {e:?}");
            assert_eq!(e.data["errno"], 13, "{what}");
            assert_eq!(e.data["pid"], 200, "{what}");
            assert_eq!(e.data["comm"], "fuse-overlayfs", "{what}");
            assert_eq!(e.data["entry"], what);
            assert!(
                e.message.contains("process 200 (fuse-overlayfs)"),
                "{}",
                e.message
            );
        };
        named(kind_and(destroy_preflight(&bx.env, &p)));

        p.report_uninspected = true;
        let c = destroy_preflight(&bx.env, &p).unwrap();
        assert_eq!(c.uninspected.len(), 1, "{what}: {c:?}");
        assert_eq!(c.uninspected[0].pid, 200);
        assert_eq!(c.uninspected[0].what, [what]);
        assert_eq!(c.uninspected[0].errno, 13);
        assert!(
            c.blockers
                .iter()
                .any(|b| matches!(b, BtrfsBlocker::OpenReference { pid: 300, .. })),
            "{what}: {:?}",
            c.blockers
        );
        assert!(!c.blockers.contains(&BtrfsBlocker::ScanTruncated));

        named(kind_and(subvolume_delete(
            &bx.env,
            &BtrfsSubvolumeDeleteParams {
                role: crate::proto::Role::Admin,
                subvolume: pref("data", "mnt"),
                subvolume_id: c.subvolume_id,
            },
        )));
        assert!(!bx.log().contains("delete"), "{what}: {}", bx.log());
    }
}

/// A table of a process whose namespace is not known is still searched.
#[test]
fn a_mount_in_an_unknown_namespace_blocks() {
    let Some(bx) = Bx::new() else { return };
    bx.process(
        200,
        "nginx",
        "50 49 0:42 /@vol/mnt/html /usr/share/nginx/html rw - btrfs /dev/vdb rw\n",
    );
    crate::zfs::test_support::refuse(&bx.path("proc/200"), "ns/mnt");
    let mut p = pre("data", "mnt");
    p.report_uninspected = true;
    let c = destroy_preflight(&bx.env, &p).unwrap();
    assert!(
        c.blockers.contains(&BtrfsBlocker::NamespaceMount {
            pid: 200,
            comm: "nginx".into(),
            mnt_ns: 0,
            container: None
        }),
        "{:?}",
        c.blockers
    );
}

#[test]
fn a_project_directory_blocks_and_a_policy_refusal_is_reported() {
    let Some(bx) = Bx::new() else { return };
    std::fs::write(bx.path("apps/web/compose.yaml"), "services: {}\n").unwrap();
    bx.out(
        "subvolume_show@web",
        &show_block("@apps/web", SUB_UUID, "-", 300, "-"),
    );
    bx.out("subvolume_list", "");
    let c = destroy_preflight(&bx.env, &pre("apps", "web")).unwrap();
    assert_eq!(
        c.blockers,
        [BtrfsBlocker::ProjectDirectory {
            project: "web".into()
        }]
    );

    // Without a compose file (a teardown removed it first) it is no
    // longer a project directory.
    std::fs::remove_file(bx.path("apps/web/compose.yaml")).unwrap();
    let c = destroy_preflight(&bx.env, &pre("apps", "web")).unwrap();
    assert_eq!(c.blockers, []);

    // `data/other` is outside `btrfs.subvolumes`: reported, not an error.
    bx.mkdir("data/other");
    bx.out(
        "subvolume_show@other",
        &show_block("@vol/other", SUB_UUID, "-", 300, "-"),
    );
    let c = destroy_preflight(&bx.env, &pre("data", "other")).unwrap();
    assert!(
        matches!(&c.blockers[0], BtrfsBlocker::Denied { rule, .. } if rule == "btrfs_subvolumes"),
        "{:?}",
        c.blockers
    );
}

#[test]
fn a_directory_that_is_not_a_subvolume_is_a_conflict() {
    let Some(bx) = Bx::new() else { return };
    std::fs::write(bx.path("canned/subvolume_show@mnt.rc"), "1").unwrap();
    std::fs::write(
        bx.path("canned/subvolume_show@mnt.err"),
        "ERROR: Not a Btrfs subvolume: Invalid argument\n",
    )
    .unwrap();
    let e = kind_and(destroy_preflight(&bx.env, &pre("data", "mnt")));
    assert_eq!(e.data_str("reason"), Some("not_a_subvolume"));
}

// ---------------------------------------------------------------------------
// btrfs.subvolume_delete
// ---------------------------------------------------------------------------

fn del(rel: &str, id: u64) -> BtrfsSubvolumeDeleteParams {
    BtrfsSubvolumeDeleteParams {
        role: crate::proto::Role::Admin,
        subvolume: pref("data", rel),
        subvolume_id: id,
    }
}

#[test]
fn delete_names_the_leaf_of_the_parent_after_comparing_the_id() {
    let Some(bx) = Bx::new() else { return };
    let real = bx.real("data/mnt");
    std::fs::write(bx.path("canned/rm"), &real).unwrap();
    let r = subvolume_delete(&bx.env, &del("mnt", 300)).unwrap();
    assert_eq!(r.deleted, pref("data", "mnt"));
    assert_eq!(r.subvolume_id, 300);
    assert!(r.before.is_some());
    let argvs = bx.argvs();
    let last = argvs.last().unwrap();
    assert!(
        last.starts_with("ARGV [subvolume] [delete] [--commit-after] [--] [/proc/self/fd/"),
        "{last}"
    );
    assert!(!last.contains("--subvolid"), "{last}");
    assert!(
        bx.log().ends_with(&format!("REAL {real}\n")),
        "the path is the leaf of the parent fd: {}",
        bx.log()
    );
    assert!(!bx.path("data/mnt").exists());
}

#[test]
fn delete_refuses_a_changed_id_and_any_blocker_before_deleting() {
    let Some(bx) = Bx::new() else { return };
    let e = kind_and(subvolume_delete(&bx.env, &del("mnt", 999)));
    assert_eq!(e.data_str("reason"), Some("changed"));

    bx.out("subvolume_list", "ID 301 gen 11 top level 300 path inner\n");
    let e = kind_and(subvolume_delete(&bx.env, &del("mnt", 300)));
    assert_eq!(e.kind, ErrorKind::Conflict);
    assert_eq!(e.data_str("reason"), Some("blocked"));
    assert_eq!(
        e.data["blockers"],
        serde_json::json!([{"kind": "nested_subvolume", "path": "inner", "subvolume_id": 301}])
    );
    assert!(
        !bx.log().contains("[delete]"),
        "nothing is deleted while a blocker stands: {}",
        bx.log()
    );
    assert!(bx.path("data/mnt").exists());
}

#[test]
fn delete_needs_the_allow_list_and_reports_a_survivor() {
    let Some(bare) = Bx::with_policy(false) else {
        return;
    };
    let e = kind_and(subvolume_delete(&bare.env, &del("mnt", 300)));
    assert_eq!(e.data_str("rule"), Some("btrfs_subvolumes"));
    assert!(bare.argvs().is_empty());

    // btrfs exits 0 but the subvolume is still there.
    let Some(bx) = Bx::new() else { return };
    let e = kind_and(subvolume_delete(&bx.env, &del("mnt", 300)));
    assert_eq!(e.kind, ErrorKind::Internal);
    assert!(e.message.contains("still present"), "{}", e.message);
}

// ---------------------------------------------------------------------------
// btrfs.snapshots and btrfs.snapshot_delete
// ---------------------------------------------------------------------------

const SNAP: &str = "pre-web-20240101T000000";

/// `data/mnt/.snapshots` with one snapshot of `data/mnt`, a plain
/// directory, and a read-only snapshot of something else.
fn with_snapshots(bx: &Bx) {
    for d in [SNAP, "plain", "foreign"] {
        bx.mkdir(&format!("data/mnt/.snapshots/{d}"));
    }
    bx.out(
        &format!("subvolume_show@{SNAP}"),
        &show_block(
            &format!("@vol/mnt/.snapshots/{SNAP}"),
            SNAP_UUID,
            SUB_UUID,
            301,
            "readonly",
        ),
    );
    std::fs::write(bx.path("canned/subvolume_show@plain.rc"), "1").unwrap();
    std::fs::write(
        bx.path("canned/subvolume_show@plain.err"),
        "ERROR: Not a Btrfs subvolume: Invalid argument\n",
    )
    .unwrap();
    bx.out(
        "subvolume_show@foreign",
        &show_block(
            "@vol/mnt/.snapshots/foreign",
            "22222222-0000-0000-0000-000000000000",
            "33333333-0000-0000-0000-000000000000",
            320,
            "readonly",
        ),
    );
}

#[test]
fn snapshots_lists_the_read_only_snapshots_of_the_subvolume() {
    let Some(bx) = Bx::new() else { return };
    with_snapshots(&bx);
    let r = snapshots(&bx.env, &sub("data", "mnt")).unwrap();
    assert!(r.snapshot_dir);
    assert_eq!(
        r.snapshots,
        [BtrfsSnapshotRow {
            name: SNAP.into(),
            subvolume_id: 301,
            uuid: SNAP_UUID.into(),
            creation_time: Some("2024-01-01 00:00:00 +0000".into()),
        }]
    );
    assert_eq!(r.other, 2);
    assert_eq!(r.hidden, 0);
    assert!(
        bx.argvs()
            .iter()
            .all(|a| a.starts_with("ARGV [subvolume] [show]")),
        "read-only: {:?}",
        bx.argvs()
    );
}

#[test]
fn snapshots_without_a_snapshots_directory_is_empty() {
    let Some(bx) = Bx::new() else { return };
    let r = snapshots(&bx.env, &sub("data", "mnt")).unwrap();
    assert!(!r.snapshot_dir);
    assert!(r.snapshots.is_empty());
}

fn snap_del(rel: &str) -> BtrfsSnapshotDeleteParams {
    BtrfsSnapshotDeleteParams {
        role: crate::proto::Role::Admin,
        snapshot: pref("data", rel),
    }
}

#[test]
fn snapshot_delete_deletes_a_pre_snapshot_by_name() {
    let Some(bx) = Bx::new() else { return };
    with_snapshots(&bx);
    // Listed from the snapshot, nothing is below it.
    bx.out("subvolume_list", "");
    let real = bx.real(&format!("data/mnt/.snapshots/{SNAP}"));
    std::fs::write(bx.path("canned/rm"), &real).unwrap();
    let r = snapshot_delete(&bx.env, &snap_del(&format!("mnt/.snapshots/{SNAP}"))).unwrap();
    assert_eq!(r.subvolume_id, 301);
    let last = bx.argvs().pop().unwrap();
    assert!(
        last.starts_with("ARGV [subvolume] [delete] [--commit-after] [--] [/proc/self/fd/"),
        "{last}"
    );
    assert!(bx.log().ends_with(&format!("REAL {real}\n")),);
    assert_eq!(
        snapshot_delete_keys(&bx.env.rt, &snap_del(&format!("mnt/.snapshots/{SNAP}")))
            .unwrap()
            .len(),
        0,
        "data is not a projects root"
    );
}

#[test]
fn snapshot_delete_refuses_what_is_not_a_read_only_pre_snapshot_of_its_subvolume() {
    let Some(bx) = Bx::new() else { return };
    with_snapshots(&bx);
    let kind = |r| kind_and(r);
    // Not in `.snapshots`, or not `pre-`.
    for bad in ["mnt/pre-x", "mnt/.snapshots/plain", "mnt/.snapshots/keep-1"] {
        let e = kind(snapshot_delete(&bx.env, &snap_del(bad)));
        assert_eq!(e.kind, ErrorKind::InvalidInput, "{bad}");
    }
    // A snapshot of another subvolume.
    bx.mkdir("data/mnt/.snapshots/pre-foreign");
    bx.out(
        "subvolume_show@pre-foreign",
        &show_block(
            "@vol/x",
            SNAP_UUID,
            "33333333-0000-0000-0000-000000000000",
            330,
            "readonly",
        ),
    );
    let e = kind(snapshot_delete(
        &bx.env,
        &snap_del("mnt/.snapshots/pre-foreign"),
    ));
    assert_eq!(e.data_str("reason"), Some("not_a_snapshot_of"));
    // A writable subvolume.
    bx.mkdir("data/mnt/.snapshots/pre-rw");
    bx.out(
        "subvolume_show@pre-rw",
        &show_block("@vol/x", SNAP_UUID, SUB_UUID, 331, "-"),
    );
    let e = kind(snapshot_delete(&bx.env, &snap_del("mnt/.snapshots/pre-rw")));
    assert_eq!(e.data_str("reason"), Some("not_read_only"));
    assert!(!bx.log().contains("[delete]"), "{}", bx.log());
}

#[test]
fn a_mounted_snapshot_is_not_deleted() {
    let Some(bx) = Bx::new() else { return };
    with_snapshots(&bx);
    bx.mounts(&format!(
        "40 22 0:42 /@vol/mnt/.snapshots/{SNAP} /mnt/restore ro - btrfs /dev/vdb ro\n"
    ));
    let e = kind_and(snapshot_delete(
        &bx.env,
        &snap_del(&format!("mnt/.snapshots/{SNAP}")),
    ));
    assert_eq!(e.data_str("reason"), Some("blocked"));
    assert!(!bx.log().contains("[delete]"));
}

// ---------------------------------------------------------------------------
// Real `btrfs subvolume list` output (btrfs-progs on a real filesystem)
// ---------------------------------------------------------------------------
//
// Layout: subvolumes `hl` (256), `hl/web` (257), `hl/web/.snapshots/pre-1`
// (258, a read-only snapshot) and `hl/web/inner` (259). Listing a subvolume
// prints it and its ancestors with top-level paths and everything below it
// with paths relative to it.

/// `btrfs subvolume list -- <web>`.
const LIST_WEB: &str = "\
ID 256 gen 9 top level 5 path hl
ID 257 gen 9 top level 256 path hl/web
ID 258 gen 9 top level 257 path .snapshots/pre-1
ID 259 gen 10 top level 257 path inner
";

fn names(r: &BtrfsSubvolumesResult) -> Vec<&str> {
    r.subvolumes.iter().map(|s| s.rel_path.as_str()).collect()
}

fn web_params() -> BtrfsSubvolumesParams {
    BtrfsSubvolumesParams {
        mount: pref("data", "mnt"),
        role: tenant(),
    }
}

#[test]
fn real_listing_of_a_nested_subvolume_excludes_it_and_its_ancestors() {
    let Some(fx) = Fx::new(true) else { return };
    fx.out(
        "subvolume_show",
        &show_block("hl/web", SUB_UUID, "-", 257, "-"),
    );
    fx.out("subvolume_list", LIST_WEB);
    let r = subvolumes(&fx.rt, &web_params()).unwrap();
    assert_eq!(names(&r), [".snapshots/pre-1", "inner"]);
    assert_eq!(
        r.subvolumes.iter().map(|s| s.id).collect::<Vec<_>>(),
        [258, 259]
    );
    assert_eq!((r.hidden, r.unreadable), (0, 0));
}

#[test]
fn real_listing_names_deeper_nesting_and_skips_siblings() {
    let Some(fx) = Fx::new(true) else { return };
    // `x` (273) holds `y` (274); listed from `x`, its siblings and ancestors
    // carry top-level paths and `y` a path relative to `x`.
    fx.out(
        "subvolume_show",
        &show_block("hl/web/x", SUB_UUID, "-", 273, "-"),
    );
    fx.out(
        "subvolume_list",
        "ID 256 gen 9 top level 5 path hl\n\
         ID 257 gen 25 top level 256 path hl/web\n\
         ID 258 gen 9 top level 257 path hl/web/.snapshots/pre-1\n\
         ID 259 gen 10 top level 257 path hl/web/inner\n\
         ID 273 gen 25 top level 257 path hl/web/x\n\
         ID 274 gen 25 top level 273 path y\n\
         ID 275 gen 25 top level 274 path y/z w \n",
    );
    let r = subvolumes(&fx.rt, &web_params()).unwrap();
    assert_eq!(names(&r), ["y", "y/z w "]);
}

#[test]
fn a_descendant_path_that_repeats_the_subvolume_path_is_not_stripped_again() {
    let Some(fx) = Fx::new(true) else { return };
    // Real: a plain directory `hl/web/hl/web` inside `hl/web` holding
    // subvolume `foo` is printed `hl/web/foo`, already relative.
    fx.out(
        "subvolume_show",
        &show_block("hl/web", SUB_UUID, "-", 257, "-"),
    );
    fx.out(
        "subvolume_list",
        "ID 256 gen 9 top level 5 path hl\n\
         ID 257 gen 25 top level 256 path hl/web\n\
         ID 276 gen 26 top level 257 path hl/web/foo\n",
    );
    let r = subvolumes(&fx.rt, &web_params()).unwrap();
    assert_eq!(names(&r), ["hl/web/foo"]);
}

#[test]
fn a_subvolume_at_the_filesystem_top_level_has_everything_below_it() {
    let Some(fx) = Fx::new(true) else { return };
    fx.out("subvolume_show", TOP_SHOW);
    fx.out(
        "subvolume_list",
        "ID 256 gen 9 top level 5 path hl\n\
         ID 257 gen 9 top level 256 path hl/web\n\
         ID 258 gen 9 top level 257 path hl/web/.snapshots/pre-1\n",
    );
    let r = subvolumes(&fx.rt, &web_params()).unwrap();
    assert_eq!(names(&r), ["hl", "hl/web", "hl/web/.snapshots/pre-1"]);
}

#[test]
fn real_preflight_of_a_nested_subvolume_reports_only_what_is_below() {
    let Some(bx) = Bx::new() else { return };
    bx.out(
        "subvolume_show@mnt",
        &show_block("hl/web", SUB_UUID, "-", 257, "-"),
    );
    bx.out("subvolume_list", LIST_WEB);
    let c = destroy_preflight(&bx.env, &pre("data", "mnt")).unwrap();
    assert_eq!(c.snapshots, ["pre-1"]);
    assert_eq!(
        c.blockers,
        [
            BtrfsBlocker::NestedSubvolume {
                path: ".snapshots/pre-1".into(),
                subvolume_id: 258
            },
            BtrfsBlocker::NestedSubvolume {
                path: "inner".into(),
                subvolume_id: 259
            },
        ],
        "`hl` and `hl/web` are ancestors and itself, not nested"
    );
}

#[test]
fn real_preflight_of_a_leaf_subvolume_has_no_nested_blocker() {
    let Some(bx) = Bx::new() else { return };
    // `inner` (259) listed from itself: only itself and its ancestors.
    bx.out(
        "subvolume_show@mnt",
        &show_block("hl/web/inner", SUB_UUID, "-", 259, "-"),
    );
    bx.out(
        "subvolume_list",
        "ID 256 gen 9 top level 5 path hl\n\
         ID 257 gen 10 top level 256 path hl/web\n\
         ID 258 gen 9 top level 257 path hl/web/.snapshots/pre-1\n\
         ID 259 gen 10 top level 257 path hl/web/inner\n",
    );
    let c = destroy_preflight(&bx.env, &pre("data", "mnt")).unwrap();
    assert!(c.blockers.is_empty(), "{:?}", c.blockers);
    assert!(c.snapshots.is_empty());
}
