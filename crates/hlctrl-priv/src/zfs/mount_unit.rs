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
//! fds every other op uses, so no symlink on the way to a directory is
//! followed. A unit file may itself be a symlink (NixOS links its units into
//! the store, and a mask is one): it is `fstatat`ed with
//! `AT_SYMLINK_NOFOLLOW` and never opened or read; only a symlink's own text
//! is read (`readlinkat`), to tell a mask from an alias.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::FileType;

use crate::fsops::resolve::{DIR_RDONLY, open_beneath, stat_name};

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
    /// A directory that is absent, is a symlink or cannot be read is left
    /// out: the lookup is best effort, and a unit in it is not found.
    pub fn open(host: BorrowedFd<'_>, dirs: &[String]) -> Self {
        Self {
            dirs: dirs
                .iter()
                .filter_map(|d| {
                    open_beneath(
                        host,
                        d.trim_start_matches('/'),
                        DIR_RDONLY,
                        "unit directory",
                    )
                    .ok()
                })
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
}
