//! `storage.identify` against a fixture: a temp directory, a fixture
//! `/proc/self/mountinfo` naming the temp directory's real device, a
//! filesystem-type probe that answers by path prefix (the temp directory is
//! on whatever filesystem the runner has), and a fake `btrfs` script.
//!
//! Real ZFS and btrfs are exercised by the VM suite.

#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::*;
use crate::compose::project::ComposeProjectResolver;
use crate::exec::Programs;
use crate::fsops::accounts::AccountDb;
use crate::fsops::resolve::Roots;
use crate::lock::{LockDirs, Locker};
use crate::ops::{Runtime, RuntimePolicySource};
use crate::policy::load::parse_policy;
use crate::proto::ops::{Features, Platform};
use crate::proto::types::FsAbsPath;
use crate::proto::wire::Request;
use crate::server::{NoLog, Server, StaticHost, peer_cred};

/// `EXT4_SUPER_MAGIC`: what the probe answers for a path no prefix names.
const EXT4: i128 = 0xef53;

const SHOW: &str = "@vol/subvol\n\tName: \t\t\tsubvol\n\tUUID: \t\t\t1f2e-aa\n\tParent UUID: \t\t-\n\
                    \tSubvolume ID: \t\t256\n\tFlags: \t\t\t-\n";

fn own_uid() -> u32 {
    let (a, _b) = UnixStream::pair().unwrap();
    peer_cred(&a).unwrap().uid
}

type Prefixes = Arc<Mutex<Vec<(Vec<u8>, i128)>>>;

struct Fx {
    _dir: tempfile::TempDir,
    /// The temp directory's canonical path.
    t: PathBuf,
    rt: Arc<Runtime>,
    env: Arc<StorageEnv>,
    /// The temp directory's device, as mountinfo prints it.
    dev: DevId,
    fs: Prefixes,
}

impl Fx {
    /// Roots `apps` (projects) and `data` under the temp directory; the
    /// policy allows `data/**` only and blocks `blocked/**`, the dataset
    /// `tank/blocked` and everything under `data/hidden`. None of it may
    /// change an answer.
    fn new(with_btrfs: bool) -> Option<Fx> {
        let uid = own_uid();
        if uid == 0 {
            crate::test_require::skip(
                "the fixture policy's peer_uid must not be 0: run the test as an unprivileged uid",
            );
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let t = std::fs::canonicalize(dir.path()).unwrap();
        for d in ["apps/web", "data/hidden", "proc/self/ns", "bin", "blocked"] {
            std::fs::create_dir_all(t.join(d)).unwrap();
        }
        std::fs::write(t.join("proc/self/ns/mnt"), b"").unwrap();
        let dev = DevId::from_dev_t(std::fs::metadata(&t).unwrap().dev());
        let script = t.join("bin/btrfs");
        crate::exec::testing::write_script(
            &script,
            r#"#!/bin/sh
for a in "$@"; do
  case "$a" in /proc/self/fd/*) real="$(readlink -f "$a")" ;; esac
done
case "$1 $2" in
  "subvolume show") ;;
  *) echo "unexpected argv: $*" >&2; exit 99 ;;
esac
if [ "$(basename "$real")" = subvol ]; then
  printf '%s' "$SHOW"
  exit 0
fi
echo "ERROR: Not a Btrfs subvolume: Invalid argument" >&2
exit 1
"#
            .replace("\"$SHOW\"", &format!("'{SHOW}'"))
            .as_str(),
        );
        let td = t.display();
        let yaml = format!(
            r#"
version: 1
peer_uid: {uid}
roots:
  apps:
    path: "{td}/apps"
    projects: true
  data:
    path: "{td}/data"
fs:
  allow_paths: ["{td}/data/**"]
  block_paths: ["{td}/blocked", "{td}/blocked/**", "{td}/data/hidden", "{td}/data/hidden/**"]
  allow_datasets: ["tank/data"]
  block_datasets: ["tank/blocked", "tank/data/hidden"]
"#
        );
        let policy = parse_policy(&yaml).expect("fixture policy is valid");
        let roots = match Roots::open(&policy) {
            Ok(r) => r,
            Err((name, e)) => {
                crate::test_require::skip(format!("root {name} did not open ({e})"));
                return None;
            }
        };
        let programs = Arc::new(if with_btrfs {
            Programs::for_tests(
                Platform::Debian,
                &[(Program::Btrfs, script.to_str().unwrap())],
            )
        } else {
            Programs::none(Platform::Debian)
        });
        let rt = Arc::new(Runtime {
            policy,
            digest: "sha256:test".to_string(),
            policy_path: "/etc/hlctrl/policy.yaml".to_string(),
            roots,
            accounts: AccountDb::system(),
            projects: Box::new(ComposeProjectResolver::new(Arc::new(Programs::none(
                Platform::Debian,
            )))),
            locker: Locker::new(LockDirs::new(t.join("locks"), t.join("holders"))),
            programs: programs.clone(),
            baseline: crate::baseline::store::BaselineStore::system(),
        });
        let fs: Prefixes = Arc::new(Mutex::new(Vec::new()));
        let probe = fs.clone();
        let env = Arc::new(StorageEnv {
            programs,
            proc_base: t.join("proc").display().to_string(),
            fs_type: Arc::new(move |fd, _st| {
                let real = std::fs::read_link(crate::fsops::fixed::proc_fd_path(&fd)).unwrap();
                let real = real.as_os_str().as_bytes();
                Ok(probe
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|(p, _)| {
                        real.starts_with(p) && matches!(real.get(p.len()), None | Some(b'/'))
                    })
                    .max_by_key(|(p, _)| p.len())
                    .map_or(EXT4, |(_, m)| *m))
            }),
        });
        let fx = Fx {
            _dir: dir,
            t,
            rt,
            env,
            dev,
            fs,
        };
        fx.table(&[]);
        Some(fx)
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.t.join(rel)
    }

    fn s(&self, rel: &str) -> String {
        self.p(rel).display().to_string()
    }

    /// Paths at or beneath `path` are on a filesystem of type `magic`.
    fn on_fs(&self, path: &Path, magic: i128) {
        self.fs
            .lock()
            .unwrap()
            .push((path.as_os_str().as_bytes().to_vec(), magic));
    }

    /// The mount table: a root row, then one row per `(fs type, root,
    /// mount point, source, device)`. The mount point is written as raw
    /// bytes with mountinfo's escapes, as the kernel writes it.
    fn table(&self, rows: &[(&str, &str, &[u8], &str, DevId)]) {
        let mut s: Vec<u8> = b"1 0 0:1 / / rw shared:1 - ext4 /dev/sda1 rw\n".to_vec();
        for (i, (fs, root, mp, src, dev)) in rows.iter().enumerate() {
            let mut mp_enc = Vec::new();
            for b in *mp {
                match b {
                    b' ' => mp_enc.extend_from_slice(b"\\040"),
                    b'\\' => mp_enc.extend_from_slice(b"\\134"),
                    b => mp_enc.push(*b),
                }
            }
            s.extend_from_slice(format!("{} 1 {dev} {root} ", i + 10).as_bytes());
            s.extend_from_slice(&mp_enc);
            s.extend_from_slice(format!(" rw shared:{} - {fs} {src} rw\n", i + 10).as_bytes());
        }
        std::fs::write(self.p("proc/self/mountinfo"), s).unwrap();
    }

    /// A ZFS dataset `src` mounted whole at `mp` (on the temp directory's
    /// device), and that subtree on ZFS.
    fn zfs_at(&self, src: &str, mp: &Path) {
        self.on_fs(mp, ZFS_SUPER_MAGIC);
        self.table(&[("zfs", "/", mp.as_os_str().as_bytes(), src, self.dev)]);
    }

    fn identify(&self, path: &str) -> Result<StorageIdentity, HelperError> {
        identify(
            &self.env,
            &StorageIdentifyParams {
                path: FsAbsPath::parse(path).unwrap(),
            },
        )
    }

    fn ok(&self, path: &str) -> StorageIdentity {
        self.identify(path).unwrap()
    }

    /// One call through the real server, with the fixture's policy loaded.
    fn call(&self, params: Value) -> Value {
        let mut d = Dispatcher::new();
        register_with(&mut d, &self.env);
        let server = Server::new(
            Box::new(RuntimePolicySource(self.rt.clone())),
            Box::new(StaticHost {
                platform: Platform::Debian,
                features: Features::default(),
            }),
            d,
        )
        .with_log(Box::new(NoLog));
        let (mut client, srv) = UnixStream::pair().unwrap();
        let handle = std::thread::spawn(move || {
            let write = srv.try_clone().unwrap();
            server.serve(srv, write);
        });
        let line = Request {
            id: 1,
            method: "storage.identify".into(),
            params: params.as_object().cloned(),
        }
        .to_line();
        client.write_all(&line).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).unwrap();
        handle.join().unwrap();
        out.split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice::<Value>(l).unwrap())
            .find(|v| v.get("id").is_some())
            .expect("a response")
    }
}

fn ds(name: &str) -> Dataset {
    Dataset::parse(name).unwrap()
}

// ---------------------------------------------------------------------------
// Policy plays no part
// ---------------------------------------------------------------------------

/// A path outside every configured root resolves, on ZFS and off it.
#[test]
fn a_path_outside_every_root_resolves() {
    let Some(fx) = Fx::new(true) else { return };
    std::fs::create_dir_all(fx.p("elsewhere/ds/sub")).unwrap();
    std::fs::create_dir_all(fx.p("plain/dir")).unwrap();
    fx.zfs_at("tank/elsewhere", &fx.p("elsewhere/ds"));
    let r = fx.ok(&fx.s("elsewhere/ds/sub"));
    assert!(r.exists);
    assert_eq!(r.kind, Some(StorageKind::Dir));
    let z = r.zfs.unwrap();
    assert_eq!(z.dataset, ds("tank/elsewhere"));
    assert_eq!(z.mountpoint.as_deref(), Some(fx.s("elsewhere/ds").as_str()));
    assert!(!z.is_dataset_root);
    assert!(r.btrfs.is_none());
    // `/` itself is answered too (with a table that does not claim the
    // temp directory's device, which may be `/`'s, as ZFS).
    fx.table(&[]);
    let root = fx.ok("/");
    assert!(root.exists);
    assert_eq!(root.resolved_path.as_deref(), Some("/"));
}

/// Paths a block entry covers (`fs.block_paths` and `fs.block_datasets`),
/// and one beneath a root no allow entry covers, resolve through the real
/// server with that policy loaded: the op never consults it.
#[test]
fn block_and_allow_entries_never_change_the_answer() {
    let Some(fx) = Fx::new(true) else { return };
    fx.zfs_at("tank/blocked", &fx.p("blocked"));
    let r = fx.call(json!({"path": fx.s("blocked")}));
    let res = &r["result"];
    assert_eq!(res["exists"], true, "{r}");
    assert_eq!(res["zfs"]["dataset"], "tank/blocked", "{r}");
    assert_eq!(res["zfs"]["is_dataset_root"], true, "{r}");
    assert_eq!(res["kind"], "dir");

    fx.zfs_at("tank/data/hidden", &fx.p("data/hidden"));
    let r = fx.call(json!({"path": fx.s("data/hidden")}));
    assert_eq!(r["result"]["zfs"]["dataset"], "tank/data/hidden", "{r}");
    assert_eq!(r["result"]["zfs"]["is_dataset_root"], true, "{r}");

    // `apps` is a root with no allow entry: still answered.
    fx.zfs_at("tank/apps", &fx.p("apps"));
    let r = fx.call(json!({"path": fx.s("apps/web")}));
    assert_eq!(r["result"]["zfs"]["dataset"], "tank/apps", "{r}");
    assert_eq!(r["result"]["zfs"]["is_dataset_root"], false, "{r}");
}

// ---------------------------------------------------------------------------
// ZFS
// ---------------------------------------------------------------------------

#[test]
fn the_dataset_root_and_a_directory_inside_it() {
    let Some(fx) = Fx::new(true) else { return };
    std::fs::create_dir_all(fx.p("pool/app/config")).unwrap();
    std::fs::write(fx.p("pool/app/config/x.yml"), b"x").unwrap();
    fx.zfs_at("tank/app", &fx.p("pool/app"));
    let root = fx.ok(&fx.s("pool/app")).zfs.unwrap();
    assert!(root.is_dataset_root);
    assert_eq!(root.dataset, ds("tank/app"));
    assert!(root.snapshot.is_none());
    let sub = fx.ok(&fx.s("pool/app/config")).zfs.unwrap();
    assert!(!sub.is_dataset_root);
    assert_eq!(sub.dataset, ds("tank/app"));
    let file = fx.ok(&fx.s("pool/app/config/x.yml"));
    assert_eq!(file.kind, Some(StorageKind::File));
    assert!(!file.zfs.unwrap().is_dataset_root);
}

/// The dataset is mounted here only through a bind of a sub-directory: the
/// dataset is reported, `mountpoint` is absent, and the bind's mount point
/// is not the dataset's root.
#[test]
fn a_bind_of_a_sub_directory_reports_the_dataset_and_no_root() {
    let Some(fx) = Fx::new(true) else { return };
    std::fs::create_dir_all(fx.p("bind")).unwrap();
    fx.on_fs(&fx.p("bind"), ZFS_SUPER_MAGIC);
    let bind = fx.p("bind");
    fx.table(&[(
        "zfs",
        "/data",
        bind.as_os_str().as_bytes(),
        "tank/app",
        fx.dev,
    )]);
    let z = fx.ok(&fx.s("bind")).zfs.unwrap();
    assert_eq!(z.dataset, ds("tank/app"));
    assert!(z.mountpoint.is_none());
    assert!(!z.is_dataset_root);

    // With the dataset also mounted whole elsewhere, that is its mountpoint;
    // the bind is still not its root, and the whole mount is.
    std::fs::create_dir_all(fx.p("whole")).unwrap();
    fx.on_fs(&fx.p("whole"), ZFS_SUPER_MAGIC);
    let whole = fx.p("whole");
    fx.table(&[
        ("zfs", "/", whole.as_os_str().as_bytes(), "tank/app", fx.dev),
        (
            "zfs",
            "/data",
            bind.as_os_str().as_bytes(),
            "tank/app",
            fx.dev,
        ),
    ]);
    let z = fx.ok(&fx.s("bind")).zfs.unwrap();
    assert_eq!(z.mountpoint.as_deref(), Some(fx.s("whole").as_str()));
    assert!(!z.is_dataset_root);
    assert!(fx.ok(&fx.s("whole")).zfs.unwrap().is_dataset_root);
}

/// A dataset mounted at a name that is not UTF-8, reached through a symlink
/// with a UTF-8 name: it is the dataset's root (compared as bytes); the
/// canonical path and the mountpoint cannot be carried as text, so they are
/// absent, and nothing fails.
#[test]
fn a_mount_point_that_is_not_utf8_is_still_the_dataset_root() {
    let Some(fx) = Fx::new(true) else { return };
    let mut raw = fx.t.as_os_str().as_bytes().to_vec();
    raw.extend_from_slice(b"/caf\xe9 x");
    let mp = PathBuf::from(OsStr::from_bytes(&raw));
    if let Err(e) = std::fs::create_dir(&mp) {
        crate::test_require::skip(format!(
            "the temp filesystem refuses a non-UTF-8 name ({e})"
        ));
        return;
    }
    std::os::unix::fs::symlink(&mp, fx.p("link")).unwrap();
    fx.zfs_at("tank/odd", &mp);
    let r = fx.ok(&fx.s("link"));
    assert!(r.exists);
    assert!(r.resolved_path.is_none());
    let z = r.zfs.unwrap();
    assert_eq!(z.dataset, ds("tank/odd"));
    assert!(z.is_dataset_root);
    assert!(z.mountpoint.is_none());
}

/// A path inside a snapshot's automount (its own device, source
/// `<ds>@<s>`): the dataset and snapshot are reported, and it is not the
/// dataset's root.
#[test]
fn a_path_in_a_snapshot_reports_the_snapshot() {
    let Some(fx) = Fx::new(true) else { return };
    let shm = match tempfile::tempdir_in("/dev/shm") {
        Ok(d) => d,
        Err(e) => {
            crate::test_require::skip(format!("no /dev/shm for a second device ({e})"));
            return;
        }
    };
    let snap = std::fs::canonicalize(shm.path()).unwrap();
    let snap_dev = DevId::from_dev_t(std::fs::metadata(&snap).unwrap().dev());
    if snap_dev == fx.dev {
        crate::test_require::skip("/dev/shm is on the temp directory's device");
        return;
    }
    std::fs::create_dir_all(fx.p("pool/app")).unwrap();
    fx.on_fs(&fx.p("pool/app"), ZFS_SUPER_MAGIC);
    fx.on_fs(&snap, ZFS_SUPER_MAGIC);
    let app = fx.p("pool/app");
    fx.table(&[
        ("zfs", "/", app.as_os_str().as_bytes(), "tank/app", fx.dev),
        (
            "zfs",
            "/",
            snap.as_os_str().as_bytes(),
            "tank/app@pre-x-20260101T000000",
            snap_dev,
        ),
    ]);
    let z = fx.ok(&snap.display().to_string()).zfs.unwrap();
    assert_eq!(z.dataset, ds("tank/app"));
    assert_eq!(
        z.snapshot.unwrap().to_string(),
        "tank/app@pre-x-20260101T000000"
    );
    assert!(!z.is_dataset_root);
}

/// The cases that cannot be answered definitively are `internal`, never a
/// "plain" or empty answer.
#[test]
fn an_inconsistent_mount_table_is_internal() {
    let Some(fx) = Fx::new(true) else { return };
    std::fs::create_dir_all(fx.p("pool/app")).unwrap();
    let app = fx.p("pool/app");
    let internal = |r: Result<StorageIdentity, HelperError>| {
        assert_eq!(r.unwrap_err().kind, ErrorKind::Internal);
    };
    // The inode is on ZFS, but no row names its device.
    fx.on_fs(&app, ZFS_SUPER_MAGIC);
    internal(fx.identify(&fx.s("pool/app")));
    // Two different datasets on one device.
    fx.table(&[
        ("zfs", "/", app.as_os_str().as_bytes(), "tank/a", fx.dev),
        ("zfs", "/", app.as_os_str().as_bytes(), "tank/b", fx.dev),
    ]);
    internal(fx.identify(&fx.s("pool/app")));
    // A ZFS row for a device whose filesystem type is not ZFS.
    fx.fs.lock().unwrap().clear();
    fx.table(&[("zfs", "/", app.as_os_str().as_bytes(), "tank/a", fx.dev)]);
    internal(fx.identify(&fx.s("pool/app")));
    // An unreadable mount table.
    std::fs::write(fx.p("proc/self/mountinfo"), b"garbage\n").unwrap();
    internal(fx.identify(&fx.s("pool/app")));
}

// ---------------------------------------------------------------------------
// btrfs and other filesystems
// ---------------------------------------------------------------------------

#[test]
fn btrfs_subvolume_plain_dir_and_file() {
    let Some(fx) = Fx::new(true) else { return };
    std::fs::create_dir_all(fx.p("btr/subvol")).unwrap();
    std::fs::create_dir_all(fx.p("btr/plain")).unwrap();
    std::fs::write(fx.p("btr/file"), b"x").unwrap();
    fx.on_fs(&fx.p("btr"), BTRFS_SUPER_MAGIC);
    let r = fx.ok(&fx.s("btr/subvol"));
    assert!(r.zfs.is_none());
    let b = r.btrfs.unwrap();
    assert!(b.is_subvolume);
    let info = b.subvolume.unwrap();
    assert_eq!(info.uuid, "1f2e-aa");
    assert_eq!(info.subvolume_id, Some(256));
    let plain = fx.ok(&fx.s("btr/plain")).btrfs.unwrap();
    assert!(!plain.is_subvolume);
    assert!(plain.subvolume.is_none());
    let file = fx.ok(&fx.s("btr/file"));
    assert_eq!(file.kind, Some(StorageKind::File));
    assert!(!file.btrfs.unwrap().is_subvolume);
}

#[test]
fn btrfs_without_the_program_is_unavailable() {
    let Some(fx) = Fx::new(false) else { return };
    std::fs::create_dir_all(fx.p("btr/subvol")).unwrap();
    fx.on_fs(&fx.p("btr"), BTRFS_SUPER_MAGIC);
    let e = fx.identify(&fx.s("btr/subvol")).unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unavailable, "{e:?}");
    // Off btrfs the program is never needed.
    std::fs::create_dir_all(fx.p("plain")).unwrap();
    assert!(fx.ok(&fx.s("plain")).btrfs.is_none());
}

/// Any other filesystem: neither block, the definitive "plain" answer.
#[test]
fn another_filesystem_sets_neither_block() {
    let Some(fx) = Fx::new(true) else { return };
    std::fs::create_dir_all(fx.p("plain/dir")).unwrap();
    let r = fx.ok(&fx.s("plain/dir"));
    assert!(r.exists);
    assert_eq!(r.kind, Some(StorageKind::Dir));
    assert_eq!(r.resolved_path.as_deref(), Some(fx.s("plain/dir").as_str()));
    assert!(r.zfs.is_none() && r.btrfs.is_none());
}

// ---------------------------------------------------------------------------
// Existence, symlinks, the path type
// ---------------------------------------------------------------------------

#[test]
fn a_missing_path_is_not_an_error() {
    let Some(fx) = Fx::new(true) else { return };
    assert_eq!(fx.ok(&fx.s("no/such/path")), StorageIdentity::default());
    // A dangling symlink, and a file used as a directory.
    std::os::unix::fs::symlink(fx.p("gone"), fx.p("dangling")).unwrap();
    assert!(!fx.ok(&fx.s("dangling")).exists);
    std::fs::write(fx.p("f"), b"x").unwrap();
    assert!(!fx.ok(&fx.s("f/below")).exists);
}

/// A symlink (final and in the middle, relative and absolute) is followed:
/// the target's storage, and the canonical path, are reported.
#[test]
fn a_symlink_reports_its_targets_storage() {
    let Some(fx) = Fx::new(true) else { return };
    std::fs::create_dir_all(fx.p("pool/app/config")).unwrap();
    fx.zfs_at("tank/app", &fx.p("pool/app"));
    std::os::unix::fs::symlink(fx.p("pool/app"), fx.p("abs")).unwrap();
    std::os::unix::fs::symlink("pool/app", fx.p("rel")).unwrap();
    let r = fx.ok(&fx.s("abs"));
    assert_eq!(r.resolved_path.as_deref(), Some(fx.s("pool/app").as_str()));
    assert!(r.zfs.unwrap().is_dataset_root);
    let r = fx.ok(&fx.s("rel/config"));
    assert_eq!(
        r.resolved_path.as_deref(),
        Some(fx.s("pool/app/config").as_str())
    );
    let z = r.zfs.unwrap();
    assert_eq!(z.dataset, ds("tank/app"));
    assert!(!z.is_dataset_root);
    // A loop is refused, typed.
    std::os::unix::fs::symlink(fx.p("loop"), fx.p("loop")).unwrap();
    let e = fx.identify(&fx.s("loop")).unwrap_err();
    assert_eq!(e.kind, ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(e.data_str("reason"), Some("symlink_loop"));
}

/// A relative or non-normalised path never reaches the handler.
#[test]
fn a_relative_or_unnormalised_path_is_refused() {
    let Some(fx) = Fx::new(true) else { return };
    for bad in [
        json!({"path": "pool/app"}),
        json!({"path": format!("{}/../x", fx.s("pool"))}),
        json!({"path": format!("{}/", fx.s("pool"))}),
        json!({"path": format!("{}//x", fx.s("pool"))}),
        json!({"path": "/x", "role": "admin"}),
        json!({}),
    ] {
        let r = fx.call(bad.clone());
        assert!(r.get("error").is_some(), "{bad}: {r}");
        assert!(r.get("result").is_none(), "{bad}: {r}");
    }
}

/// `f_type` compares as its 32-bit magic whatever its C type: a signed
/// 32-bit `f_type` carries `BTRFS_SUPER_MAGIC` as a negative value, which
/// sign-extends when widened, and still matches; the positive form and ZFS's
/// magic are unchanged.
#[test]
fn a_signed_f_type_still_matches_its_magic() {
    #[allow(clippy::cast_possible_wrap)]
    let signed = 0x9123_683e_u32 as i32;
    assert!(signed < 0);
    assert_eq!(fs_magic(i128::from(signed)), BTRFS_SUPER_MAGIC);
    assert_eq!(fs_magic(i128::from(i64::from(signed))), BTRFS_SUPER_MAGIC);
    assert_eq!(fs_magic(BTRFS_SUPER_MAGIC), BTRFS_SUPER_MAGIC);
    assert_eq!(fs_magic(ZFS_SUPER_MAGIC), ZFS_SUPER_MAGIC);
    assert_ne!(fs_magic(0xEF53), BTRFS_SUPER_MAGIC);
}
