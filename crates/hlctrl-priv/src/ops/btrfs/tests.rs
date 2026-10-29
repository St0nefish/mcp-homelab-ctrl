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
use std::os::unix::fs::DirBuilderExt;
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
for a in "$@"; do
  case "$a" in /proc/self/fd/*) printf 'REAL %s\n' "$(readlink -f "$a")" >> "$L" ;; esac
done
k="$1_$2"
[ -f "$D/$k.err" ] && cat "$D/$k.err" >&2
[ -f "$D/$k.out" ] && cat "$D/$k.out"
if [ -f "$D/$k.rc" ]; then
  exit "$(cat "$D/$k.rc")"
fi
if [ "$k" = subvolume_snapshot ] && [ -f "$D/mk" ]; then
  for last; do :; done
  mkdir "$(readlink -f "$last")"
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
"#
        );
        let policy = parse_policy(&yaml).expect("fixture policy is valid");
        let roots = match Roots::open(&policy) {
            Ok(r) => r,
            Err((name, e)) => {
                eprintln!("skipping: root {name} did not open ({e})");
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
        },
    )));
    un(kind_and(subvolumes(
        &fx.rt,
        &BtrfsSubvolumesParams {
            mount: pref("data", "mnt"),
        },
    )));
    un(kind_and(subvolume_show(
        &fx.rt,
        &BtrfsSubvolumeShowParams {
            path: pref("data", "mnt"),
        },
    )));
    un(kind_and(snapshot(
        &fx.rt,
        &BtrfsSnapshotParams {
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
        },
    ));
    assert_eq!(e.data_str("rule"), Some("snapshot_dir"));
    assert_eq!(fx.ran(), 1);
}

fn list_params() -> BtrfsSubvolumesParams {
    BtrfsSubvolumesParams {
        mount: pref("data", "mnt"),
    }
}

#[test]
fn subvolumes_at_the_top_level_are_filtered_by_policy() {
    let Some(fx) = Fx::new(true) else { return };
    fx.out(
        "subvolume_show",
        "/\n\tName: \t\t\t<FS_TREE>\n\tUUID: \t\t\taa-bb\n",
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
        "ID 300 gen 1 top level 256 path @vol/mnt/.snapshots\n\
         ID 301 gen 2 top level 300 path @vol/mnt/.snapshots/pre-web-20240101T000000\n\
         ID 302 gen 3 top level 300 path @vol/mnt/.snapshots/pre-web-20240102T000000\n\
         ID 303 gen 4 top level 256 path @vol/mnt/a\n\
         ID 304 gen 5 top level 303 path @vol/mnt/a/b\n\
         ID 305 gen 6 top level 304 path @vol/mnt/a/b/c\n",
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
    fx.out("subvolume_show", "/\n\tUUID: \t\taa\n");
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
        "ID 300 gen 1 top level 256 path @vol/mnt/a\n\
         ID 301 gen 1 top level 256 path @vol/mnt/hidden/b\n\
         ID 302 gen 1 top level 300 path @vol/mnt/a/b c\n",
    );
    let r = subvolumes(&fx.rt, &list_params()).unwrap();
    let paths: Vec<&str> = r.subvolumes.iter().map(|r| r.rel_path.as_str()).collect();
    assert_eq!(paths, ["a", "a/b c"]);
    assert_eq!(r.hidden, 1);
}

#[test]
fn rows_elsewhere_in_the_filesystem_are_not_the_mounts() {
    let Some(fx) = Fx::new(true) else { return };
    fx.out("subvolume_show", SHOW);
    fx.out(
        "subvolume_list",
        "ID 1 gen 1 top level 5 path @other/x\n\
         ID 2 gen 1 top level 5 path @vol/mnt2/x\n\
         ID 3 gen 1 top level 5 path @vol/mnt\n\
         ID 4 gen 1 top level 5 path @vol\n",
    );
    let r = subvolumes(&fx.rt, &list_params()).unwrap();
    // Neither listed nor counted as hidden: they are not below the mount.
    assert_eq!(r, BtrfsSubvolumesResult::default());
}

#[test]
fn an_unreadable_row_refuses_the_listing() {
    let Some(fx) = Fx::new(true) else { return };
    fx.out("subvolume_show", "/\n\tUUID: \t\taa\n");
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
    // Source under a root no allow entry covers.
    let e = kind_and(snapshot(&fx.rt, &snap_params("other", "sv"), T));
    assert_eq!(
        (e.kind, e.data_str("rule")),
        (ErrorKind::Denied, Some("allow_paths"))
    );
    assert_eq!(fx.ran(), 0);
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
fn the_five_ops_are_registered() {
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
    ]
    .into_iter()
    .collect();
    assert_eq!(got, want);
}
