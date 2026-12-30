//! The ops against a real btrfs filesystem, mirroring the real-VM lifecycle
//! test, less its bind-mount and process steps. Skipped unless `HLCTRL_BTRFS_LAB`
//! names the mount point of a btrfs filesystem; run as root (the `/proc` scan):
//!
//! ```text
//! HLCTRL_BTRFS_LAB=/mnt/lab sudo -E <test binary> lab_ --nocapture
//! ```

#![allow(
    clippy::disallowed_methods,
    reason = "the lab is a real directory named by the environment"
)]

use std::os::unix::fs::MetadataExt;

use super::*;
use crate::compose::project::ComposeProjectResolver;
use crate::exec::Programs;
use crate::fsops::accounts::AccountDb;
use crate::fsops::resolve::Roots;
use crate::lock::{LockDirs, Locker};
use crate::policy::load::parse_policy;
use crate::proto::ops::Platform;
use crate::proto::types::RootName;

fn pref(rel: &str) -> PathRef {
    PathRef {
        root: RootName::parse("lab").unwrap(),
        rel: RelPath::parse(rel).unwrap(),
    }
}

fn sub(rel: &str) -> BtrfsSubvolumeParams {
    BtrfsSubvolumeParams {
        role: crate::proto::Role::Admin,
        subvolume: pref(rel),
    }
}

fn checked(rel: &str) -> BtrfsDestroyPreflightParams {
    BtrfsDestroyPreflightParams {
        role: crate::proto::Role::Admin,
        subvolume: pref(rel),
        report_uninspected: false,
    }
}

fn kinds(c: &BtrfsDestroyCheck) -> Vec<&'static str> {
    c.blockers
        .iter()
        .map(|b| match b {
            BtrfsBlocker::Denied { .. } => "denied",
            BtrfsBlocker::TopLevel => "top_level",
            BtrfsBlocker::DefaultSubvolume => "default_subvolume",
            BtrfsBlocker::NestedSubvolume { .. } => "nested_subvolume",
            BtrfsBlocker::Mounted { .. } => "mounted",
            BtrfsBlocker::MountBeneath { .. } => "mount_beneath",
            BtrfsBlocker::NamespaceMount { .. } => "namespace_mount",
            BtrfsBlocker::OpenReference { .. } => "open_reference",
            BtrfsBlocker::ProjectDirectory { .. } => "project_directory",
            BtrfsBlocker::ScanTruncated => "scan_truncated",
        })
        .collect()
}

#[test]
fn lab_subvolume_lifecycle() {
    let Ok(lab) = std::env::var("HLCTRL_BTRFS_LAB") else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let t = tmp.path();
    let yaml = format!(
        "version: 1\npeer_uid: 4242\nroots:\n  lab:\n    path: \"{lab}\"\n\
         fs:\n  allow_paths: [\"{lab}/**\"]\nbtrfs:\n  subvolumes: [\"{lab}/**\"]\n"
    );
    let policy = parse_policy(&yaml).unwrap();
    let roots = Roots::open(&policy).map_err(|e| e.1).unwrap();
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
        programs: Arc::new(Programs::for_tests(
            Platform::Debian,
            &[(Program::Btrfs, "/usr/bin/btrfs")],
        )),
        baseline: crate::baseline::store::BaselineStore::system(),
    };
    let env = BtrfsEnv {
        rt: Arc::new(rt),
        proc_base: "/proc".into(),
        containers: Arc::new(crate::zfs::holders::NoContainers),
        max_pids: crate::zfs::holders::MAX_PIDS,
    };

    // Leftovers of an interrupted run.
    let _ = std::fs::remove_dir_all(format!("{lab}/itest"));
    std::fs::create_dir_all(format!("{lab}/itest")).unwrap();
    let web = "itest/web";
    let abs = format!("{lab}/{web}");

    // Create.
    let created = subvolume_create(&env, &sub(web)).unwrap();
    assert!(created.subvolume_id.is_some());
    let mode = std::fs::metadata(format!("{abs}/.snapshots"))
        .unwrap()
        .mode();
    assert_eq!(mode & 0o7777, 0o700);

    // Snapshot and list.
    let snap = snapshot(
        &env.rt,
        &BtrfsSnapshotParams {
            role: crate::proto::Role::Admin,
            subvolume: pref(web),
            slug: PreOpSlug::parse("itest").unwrap(),
        },
        unix_now(),
    )
    .unwrap();
    let snap_name = snap.snapshot.rel.file_name().to_string();
    assert!(snap_name.starts_with("pre-itest-"), "{snap_name}");
    let listed = snapshots(&env, &sub(web)).unwrap();
    assert_eq!(listed.snapshots.len(), 1, "{listed:?}");
    assert_eq!(listed.snapshots[0].name, snap_name);

    // The listing of subvolumes below the mount: the snapshot, nothing else.
    let below = subvolumes(
        &env.rt,
        &BtrfsSubvolumesParams {
            mount: pref(web),
            role: crate::proto::Role::Admin,
        },
    )
    .unwrap();
    let paths: Vec<&str> = below
        .subvolumes
        .iter()
        .map(|s| s.rel_path.as_str())
        .collect();
    assert_eq!(paths, [format!(".snapshots/{snap_name}")], "{below:?}");

    // The snapshot is a nested subvolume: the destroy is refused, and no
    // ancestor is reported as a blocker.
    let pre = destroy_preflight(&env, &checked(web)).unwrap();
    assert_eq!(kinds(&pre), ["nested_subvolume"], "{:?}", pre.blockers);
    assert_eq!(pre.snapshots, std::slice::from_ref(&snap_name));
    let refused = subvolume_delete(
        &env,
        &BtrfsSubvolumeDeleteParams {
            role: crate::proto::Role::Admin,
            subvolume: pref(web),
            subvolume_id: pre.subvolume_id,
        },
    )
    .unwrap_err();
    assert_eq!(refused.kind, ErrorKind::Conflict);
    assert_eq!(refused.data_str("reason"), Some("blocked"));

    // Remove the snapshot through the op.
    let gone = snapshot_delete(
        &env,
        &BtrfsSnapshotDeleteParams {
            role: crate::proto::Role::Admin,
            snapshot: snap.snapshot.clone(),
        },
    )
    .unwrap();
    assert!(gone.subvolume_id > 0);
    assert!(!std::path::Path::new(&format!("{abs}/.snapshots/{snap_name}")).exists());

    // Nothing blocks it. (The mount and process blockers need a bind mount and
    // a child process, which this crate's sources may not spawn; they were
    // checked by hand against the same filesystem.)
    let pre = destroy_preflight(&env, &checked(web)).unwrap();
    assert!(pre.blockers.is_empty(), "{:?}", pre.blockers);
    subvolume_delete(
        &env,
        &BtrfsSubvolumeDeleteParams {
            role: crate::proto::Role::Admin,
            subvolume: pref(web),
            subvolume_id: pre.subvolume_id,
        },
    )
    .unwrap();
    assert!(!std::path::Path::new(&abs).exists());
    std::fs::remove_dir(format!("{lab}/itest")).unwrap();
}
