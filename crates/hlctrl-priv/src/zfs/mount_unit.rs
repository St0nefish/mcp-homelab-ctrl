//! The systemd mount unit of a mount point: the name systemd derives from
//! the path, and whether a unit file of that name exists.
//!
//! A `.mount` unit declared for a dataset's mount point (a NixOS
//! `fileSystems` entry, a disko layout, a hand-written unit, or what
//! `systemd-fstab-generator` made of `/etc/fstab`) holds the mount: systemd
//! mounts it again, and a `zfs unmount` of it is refused busy while the unit
//! is active. The lookup reads the unit directories only and starts no
//! process; a unit file that exists is reported whether or not the unit is
//! active, except one that is masked: a unit whose file is a symlink to
//! `/dev/null` or is empty is not loaded, so it holds nothing (`systemctl
//! mask` makes one). As in systemd, the first directory in the search order
//! that has the name decides, so a mask in an earlier directory hides a unit
//! of the same name in a later one.
//!
//! The directories are opened beneath the host's `/` through the resolved
//! fds every other op uses, which refuse every symlink. A directory that is,
//! or lies behind, a symlink (NixOS links `/etc/systemd/system` into
//! `/etc/static`) is then followed within the host's `/`, through the
//! symlink-following lookup the storage identity read also uses
//! ([`open_following_in`]): the lookup is a read-only existence probe, so
//! what the link leads to cannot be read, listed or changed through it. A unit file may itself be a symlink
//! (NixOS links its units into the store, and a mask is one): it is
//! `fstatat`ed with `AT_SYMLINK_NOFOLLOW` and never opened or read; only a
//! symlink's own text is read (`readlinkat`), to tell a mask from an alias.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::FileType;
use rustix::io::Errno;

use crate::fsops::FsOpError;
use crate::fsops::resolve::{DIR_RDONLY, Followed, open_beneath, open_following_in, stat_name};
use crate::proto::types::RelPath;

/// The directories a unit file is looked for in, in systemd's own search
/// order (`systemd.unit(5)`): the `systemctl` runtime and persistent
/// overrides, transient units, the early generators, the administrator's,
/// the generators' and the packages', the late generators last.
pub const UNIT_DIRS: &[&str] = &[
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    "/etc/systemd/system",
    "/run/systemd/system",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/generator.late",
];

/// The longest unit name systemd accepts.
const UNIT_NAME_MAX: usize = 255;

/// The name of the `.mount` unit systemd derives from `mount_point` (the
/// escaping `systemd-escape --path --suffix=mount` applies): the path with
/// its slashes at either end dropped, each remaining `/` as `-`, and every
/// byte but `A-Za-z0-9:_.` as `\xNN` (so a literal `-` is `\x2d`), a leading
/// `.` too. The root is `-`.
///
/// `None` for a path that is not an absolute, normal path (a relative one,
/// an empty or `.` or `..` component), or a name over systemd's length
/// limit: no unit can have been derived from it.
pub fn unit_name(mount_point: &str) -> Option<String> {
    let rest = mount_point.strip_prefix('/')?;
    // Repeated slashes collapse, as systemd's path simplification does.
    let components: Vec<&str> = rest.split('/').filter(|c| !c.is_empty()).collect();
    if components.iter().any(|c| *c == "." || *c == "..") {
        return None;
    }
    let mut name = String::new();
    if components.is_empty() {
        name.push('-');
    }
    for (i, component) in components.iter().enumerate() {
        if i > 0 {
            name.push('-');
        }
        for (j, b) in component.bytes().enumerate() {
            let plain = b.is_ascii_alphanumeric() || matches!(b, b':' | b'_')
                // A `.` is plain, except as the first byte of the whole name.
                || (b == b'.' && !(i == 0 && j == 0));
            if plain {
                name.push(char::from(b));
            } else {
                name.push_str(&format!("\\x{b:02x}"));
            }
        }
    }
    name.push_str(".mount");
    (name.len() <= UNIT_NAME_MAX).then_some(name)
}

/// The unit directories that exist, opened once for a scan of many mounts.
#[derive(Debug)]
pub struct UnitDirs {
    dirs: Vec<OwnedFd>,
}

impl UnitDirs {
    /// Open each of `dirs` (absolute paths) beneath `host`, the fd of `/`.
    /// A directory that is absent or cannot be read is left out: the lookup
    /// is best effort, and a unit in it is not found. A path that is or
    /// crosses a symlink (NixOS makes `/etc/systemd/system` one, into
    /// `/etc/static`) is followed within `host` ([`open_following_in`]); a
    /// link that dangles, loops or ends at something that is not a directory
    /// leaves the directory out, without an error.
    ///
    /// Following is safe here: it is a read-only existence probe, as root, of
    /// one fixed, escaped file name in a directory that the lookup never
    /// lists, opens or reads. `RESOLVE_IN_ROOT` keeps an absolute target and
    /// a `..` inside `host`, and magic links are refused. A symlink that
    /// leads to a directory that is not the unit directory can at worst
    /// report a unit that does not hold: a false positive, which refuses a
    /// destroy and so fails safe. A false negative leaves the directory out,
    /// as before.
    pub fn open(host: BorrowedFd<'_>, dirs: &[String]) -> Self {
        Self {
            dirs: dirs
                .iter()
                .filter_map(|d| open_unit_dir(host, d.trim_start_matches('/')))
                .collect(),
        }
    }

    /// No directory: no unit is found.
    pub fn none() -> Self {
        Self { dirs: Vec::new() }
    }

    /// Whether a unit file (a symlink to one included) named `unit` holds
    /// in the first of the directories that has the name: a masked one (a
    /// symlink to `/dev/null`, or an empty file) does not, and hides the
    /// name from every later directory.
    pub fn has(&self, unit: &str) -> bool {
        for d in &self.dirs {
            match presence(d.as_fd(), unit) {
                Presence::Absent => {}
                Presence::Masked => return false,
                Presence::Unit => return true,
            }
        }
        false
    }

    /// The unit of `mount_point`: [`unit_name`] when a unit file by that
    /// name exists.
    pub fn of(&self, mount_point: &str) -> Option<String> {
        unit_name(mount_point).filter(|u| self.has(u))
    }
}

/// The unit directory `rel` (no leading `/`) beneath `host`: opened with
/// every symlink refused, and when that is what stopped it, again following
/// them within `host`. Only a directory is kept.
fn open_unit_dir(host: BorrowedFd<'_>, rel: &str) -> Option<OwnedFd> {
    match open_beneath(host, rel, DIR_RDONLY, "unit directory") {
        Ok(fd) => Some(fd),
        // A link in the middle of the path is `ELOOP`; one as the last
        // component, opened as a directory without following it, is
        // `ENOTDIR` (as is a path that names a file).
        Err(FsOpError::Symlink)
        | Err(FsOpError::Syscall {
            errno: Errno::NOTDIR,
            ..
        }) => {
            let rel = RelPath::parse(rel).ok()?;
            match open_following_in(host, &rel) {
                Ok(Followed::Found(fd, st))
                    if FileType::from_raw_mode(st.st_mode) == FileType::Directory =>
                {
                    Some(fd)
                }
                _ => None,
            }
        }
        Err(_) => None,
    }
}

/// What a unit directory has under a unit's name.
enum Presence {
    /// No entry.
    Absent,
    /// A unit file, or a link to one.
    Unit,
    /// A mask: a symlink to `/dev/null`, or an empty regular file.
    Masked,
}

/// The entry `unit` is in `dir`, not followed. A symlink whose text cannot
/// be read is a unit, not a mask: the lookup refuses on a guess rather than
/// allows on one.
fn presence(dir: BorrowedFd<'_>, unit: &str) -> Presence {
    let Ok(Some(st)) = stat_name(dir, unit) else {
        return Presence::Absent;
    };
    let masked = match FileType::from_raw_mode(st.st_mode) {
        FileType::Symlink => rustix::fs::readlinkat(dir, unit, Vec::new())
            .is_ok_and(|target| target.as_bytes() == b"/dev/null"),
        FileType::RegularFile => st.st_size == 0,
        _ => false,
    };
    if masked {
        Presence::Masked
    } else {
        Presence::Unit
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]
mod tests {
    use super::*;

    #[test]
    fn a_path_escapes_as_systemd_does() {
        let cases = [
            ("/", "-.mount"),
            (
                "/delta/docker/data/prefect",
                "delta-docker-data-prefect.mount",
            ),
            ("/srv/my-data", "srv-my\\x2ddata.mount"),
            ("/srv/a b", "srv-a\\x20b.mount"),
            ("/srv/a\\b", "srv-a\\x5cb.mount"),
            ("/srv/é", "srv-\\xc3\\xa9.mount"),
            ("/a_b:c.d", "a_b:c.d.mount"),
            ("/.hidden/x", "\\x2ehidden-x.mount"),
            ("/x/.hidden", "x-.hidden.mount"),
            ("/tank//data/", "tank-data.mount"),
            ("//", "-.mount"),
        ];
        for (path, unit) in cases {
            assert_eq!(unit_name(path).as_deref(), Some(unit), "{path}");
        }
    }

    #[test]
    fn a_path_no_unit_derives_from_has_no_name() {
        for path in ["", "tank/data", "/a/./b", "/a/../b", "/.."] {
            assert_eq!(unit_name(path), None, "{path:?}");
        }
        assert_eq!(unit_name(&format!("/{}", "a".repeat(260))), None);
    }

    #[test]
    fn the_search_path_covers_systemds_documented_directories() {
        for dir in [
            "/etc/systemd/system.control",
            "/run/systemd/system.control",
            "/run/systemd/transient",
            "/run/systemd/generator.early",
            "/etc/systemd/system",
            "/run/systemd/system",
            "/run/systemd/generator",
            "/usr/local/lib/systemd/system",
            "/usr/lib/systemd/system",
            "/lib/systemd/system",
            "/run/systemd/generator.late",
        ] {
            assert!(UNIT_DIRS.contains(&dir), "{dir}");
        }
        assert!(UNIT_DIRS.iter().all(|d| d.starts_with('/')));
    }

    #[test]
    fn a_unit_file_or_symlink_in_any_directory_is_found() {
        let td = tempfile::tempdir().unwrap();
        let root = std::fs::File::open(td.path()).unwrap();
        let dir = |n: &str| {
            let p = td.path().join(n);
            std::fs::create_dir_all(&p).unwrap();
            p
        };
        let (a, b) = (dir("etc/systemd/system"), dir("run/systemd/generator"));
        std::fs::write(a.join("srv-data.mount"), "[Mount]\n").unwrap();
        std::os::unix::fs::symlink("/nix/store/gone", b.join("srv-nix.mount")).unwrap();
        let dirs = UnitDirs::open(
            std::os::fd::AsFd::as_fd(&root),
            &[
                "/etc/systemd/system".to_string(),
                "/run/systemd/generator".to_string(),
                "/usr/lib/systemd/system".to_string(),
            ],
        );
        assert_eq!(dirs.of("/srv/data").as_deref(), Some("srv-data.mount"));
        assert_eq!(dirs.of("/srv/nix").as_deref(), Some("srv-nix.mount"));
        assert_eq!(dirs.of("/srv/other"), None);
        assert_eq!(dirs.of("relative"), None);
    }

    /// A fake host root with `etc/systemd/system` and `usr/lib/systemd/system`.
    struct Host {
        td: tempfile::TempDir,
    }

    impl Host {
        fn new() -> Self {
            let td = tempfile::tempdir().unwrap();
            for d in ["etc/systemd/system", "usr/lib/systemd/system"] {
                std::fs::create_dir_all(td.path().join(d)).unwrap();
            }
            Self { td }
        }

        fn etc(&self) -> std::path::PathBuf {
            self.td.path().join("etc/systemd/system")
        }

        fn usr(&self) -> std::path::PathBuf {
            self.td.path().join("usr/lib/systemd/system")
        }

        fn dirs(&self) -> UnitDirs {
            let root = std::fs::File::open(self.td.path()).unwrap();
            UnitDirs::open(
                std::os::fd::AsFd::as_fd(&root),
                &[
                    "/etc/systemd/system".to_string(),
                    "/usr/lib/systemd/system".to_string(),
                ],
            )
        }
    }

    #[test]
    fn a_unit_masked_by_a_symlink_to_dev_null_holds_nothing() {
        let h = Host::new();
        std::os::unix::fs::symlink("/dev/null", h.etc().join("srv-data.mount")).unwrap();
        // A link to something else is an alias, which is a unit.
        std::os::unix::fs::symlink("srv-data.mount", h.etc().join("srv-alias.mount")).unwrap();
        let dirs = h.dirs();
        assert_eq!(dirs.of("/srv/data"), None);
        assert_eq!(dirs.of("/srv/alias").as_deref(), Some("srv-alias.mount"));
    }

    #[test]
    fn an_empty_unit_file_is_a_mask() {
        let h = Host::new();
        std::fs::write(h.etc().join("srv-data.mount"), "").unwrap();
        std::fs::write(h.etc().join("srv-real.mount"), "[Mount]\n").unwrap();
        let dirs = h.dirs();
        assert_eq!(dirs.of("/srv/data"), None);
        assert_eq!(dirs.of("/srv/real").as_deref(), Some("srv-real.mount"));
    }

    #[test]
    fn a_mask_in_an_earlier_directory_beats_a_unit_in_a_later_one() {
        let h = Host::new();
        std::fs::write(h.usr().join("srv-data.mount"), "[Mount]\n").unwrap();
        std::os::unix::fs::symlink("/dev/null", h.etc().join("srv-data.mount")).unwrap();
        assert_eq!(h.dirs().of("/srv/data"), None);
    }

    #[test]
    fn a_unit_in_an_earlier_directory_is_not_unmasked_by_a_later_mask() {
        let h = Host::new();
        std::fs::write(h.etc().join("srv-data.mount"), "[Mount]\n").unwrap();
        std::os::unix::fs::symlink("/dev/null", h.usr().join("srv-data.mount")).unwrap();
        assert_eq!(h.dirs().of("/srv/data").as_deref(), Some("srv-data.mount"));
    }

    #[test]
    fn an_unmasked_unit_is_still_found_beside_a_mask_of_another() {
        let h = Host::new();
        std::fs::write(h.usr().join("srv-data.mount"), "[Mount]\n").unwrap();
        std::os::unix::fs::symlink("/dev/null", h.etc().join("srv-other.mount")).unwrap();
        let dirs = h.dirs();
        assert_eq!(dirs.of("/srv/data").as_deref(), Some("srv-data.mount"));
        assert_eq!(dirs.of("/srv/other"), None);
    }

    // ---- symlinked unit directories, within a fake host root ----

    /// A fake host root whose `/etc/systemd/system` is whatever the test
    /// links it to. `base` holds the root (`base/root`) and a sibling the
    /// root must never reach (`base/outside`).
    struct Fake {
        base: tempfile::TempDir,
    }

    impl Fake {
        fn new() -> Self {
            let base = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(base.path().join("root/etc/systemd")).unwrap();
            std::fs::create_dir_all(base.path().join("outside")).unwrap();
            Self { base }
        }

        fn root(&self) -> std::path::PathBuf {
            self.base.path().join("root")
        }

        /// A directory beneath the fake root (made, with its parents).
        fn dir(&self, rel: &str) -> std::path::PathBuf {
            let p = self.root().join(rel);
            std::fs::create_dir_all(&p).unwrap();
            p
        }

        /// A symlink at `rel` beneath the fake root, to `target` as written.
        fn link(&self, rel: &str, target: &str) {
            let p = self.root().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(target, p).unwrap();
        }

        /// The units found by `/etc/systemd/system` and nothing else.
        fn dirs(&self) -> UnitDirs {
            let root = std::fs::File::open(self.root()).unwrap();
            UnitDirs::open(
                std::os::fd::AsFd::as_fd(&root),
                &["/etc/systemd/system".to_string()],
            )
        }
    }

    #[test]
    fn a_relative_symlink_to_a_unit_directory_is_followed() {
        let f = Fake::new();
        std::fs::write(
            f.dir("etc/static/systemd/system").join("srv-data.mount"),
            "[Mount]\n",
        )
        .unwrap();
        f.link("etc/systemd/system", "../static/systemd/system");
        assert_eq!(f.dirs().of("/srv/data").as_deref(), Some("srv-data.mount"));
        assert_eq!(f.dirs().of("/srv/other"), None);
    }

    /// An absolute target is the fake root's, not the real `/`: the target
    /// exists beneath the fake root only.
    #[test]
    fn an_absolute_symlink_resolves_against_the_host_root_not_the_real_one() {
        let f = Fake::new();
        std::fs::write(
            f.dir("hlctrl-fake-units").join("srv-data.mount"),
            "[Mount]\n",
        )
        .unwrap();
        assert!(!std::path::Path::new("/hlctrl-fake-units").exists());
        f.link("etc/systemd/system", "/hlctrl-fake-units");
        assert_eq!(f.dirs().of("/srv/data").as_deref(), Some("srv-data.mount"));
    }

    /// NixOS: `/etc/systemd/system` links into `/etc/static`, itself a link
    /// into the store, and a unit file in it links into the store too.
    #[test]
    fn a_nixos_style_chain_of_links_is_followed_to_a_linked_unit_file() {
        let f = Fake::new();
        let store = f.dir("nix/store/abc-etc/etc/systemd/system");
        let unit = f.dir("nix/store/def-unit");
        std::fs::write(unit.join("srv-data.mount"), "[Mount]\n").unwrap();
        std::os::unix::fs::symlink(
            "/nix/store/def-unit/srv-data.mount",
            store.join("srv-data.mount"),
        )
        .unwrap();
        f.link("etc/static", "/nix/store/abc-etc/etc");
        f.link("etc/systemd/system", "/etc/static/systemd/system");
        let dirs = f.dirs();
        assert_eq!(dirs.of("/srv/data").as_deref(), Some("srv-data.mount"));
        // A dangling unit symlink is a unit file as well: it is never read.
        std::os::unix::fs::symlink("/nix/store/gone", store.join("srv-gone.mount")).unwrap();
        assert_eq!(f.dirs().of("/srv/gone").as_deref(), Some("srv-gone.mount"));
    }

    #[test]
    fn a_dangling_looping_or_non_directory_link_leaves_the_directory_out() {
        let f = Fake::new();
        f.link("etc/systemd/system", "/nowhere");
        assert_eq!(f.dirs().of("/srv/data"), None);
        std::fs::remove_file(f.root().join("etc/systemd/system")).unwrap();

        f.link("etc/systemd/loop-a", "loop-b");
        f.link("etc/systemd/loop-b", "loop-a");
        f.link("etc/systemd/system", "loop-a");
        assert_eq!(f.dirs().of("/srv/data"), None);
        std::fs::remove_file(f.root().join("etc/systemd/system")).unwrap();

        std::fs::write(f.root().join("etc/systemd/a-file"), "srv-data.mount").unwrap();
        f.link("etc/systemd/system", "a-file");
        assert_eq!(f.dirs().of("/srv/data"), None);
    }

    /// A `..` above the root stays at the root: the sibling directory
    /// outside it is never reached, the same name beneath the root is.
    #[test]
    fn a_link_climbing_above_the_root_is_clamped_to_it() {
        let f = Fake::new();
        let outside = f.base.path().join("outside/units");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("srv-out.mount"), "[Mount]\n").unwrap();
        std::fs::write(f.dir("outside/units").join("srv-in.mount"), "[Mount]\n").unwrap();
        // From `root/etc/systemd`, three `..` pass the root.
        f.link("etc/systemd/system", "../../../outside/units");
        let dirs = f.dirs();
        assert_eq!(dirs.of("/srv/in").as_deref(), Some("srv-in.mount"));
        assert_eq!(dirs.of("/srv/out"), None);
    }

    /// A link that is not needed is not followed: a real directory is opened
    /// as before, and a link in a later position of the list still works.
    #[test]
    fn a_symlinked_directory_and_a_real_one_are_both_searched_in_order() {
        let f = Fake::new();
        f.dir("etc/systemd/system");
        std::fs::write(f.dir("real").join("srv-real.mount"), "[Mount]\n").unwrap();
        std::fs::write(f.dir("linked").join("srv-linked.mount"), "[Mount]\n").unwrap();
        f.link("run/link", "/linked");
        f.dir("run");
        let root = std::fs::File::open(f.root()).unwrap();
        let dirs = UnitDirs::open(
            std::os::fd::AsFd::as_fd(&root),
            &["/real".to_string(), "/run/link".to_string()],
        );
        assert_eq!(dirs.of("/srv/real").as_deref(), Some("srv-real.mount"));
        assert_eq!(dirs.of("/srv/linked").as_deref(), Some("srv-linked.mount"));
    }

    /// A mask in a followed directory is honoured like one in a real one.
    #[test]
    fn a_mask_in_a_linked_directory_holds() {
        let f = Fake::new();
        let units = f.dir("etc/static/systemd/system");
        std::os::unix::fs::symlink("/dev/null", units.join("srv-data.mount")).unwrap();
        f.link("etc/systemd/system", "../static/systemd/system");
        assert_eq!(f.dirs().of("/srv/data"), None);
    }
}
