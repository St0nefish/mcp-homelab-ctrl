//! Whether an image contains a file, read from its overlay2 layer
//! directories: existence only, never content.
//!
//! An image stored by the overlay2 graph driver is a stack of layer
//! directories (`docker image inspect`'s `GraphDriver.Data`: `UpperDir` on
//! top, then `LowerDir`'s `:`-separated list, top-most first). A path is in
//! the image when the top-most layer that says anything about it holds an
//! entry there that is not a whiteout. Overlay's two ways of hiding a lower
//! layer's entry are both honoured:
//!
//! - a **whiteout**, a character device 0:0 at the path (or at one of its
//!   ancestors) in a higher layer: the entry is gone;
//! - an **opaque directory**, an ancestor carrying `trusted.overlay.opaque`
//!   (or `user.overlay.opaque`) = `y` in a higher layer: nothing beneath it
//!   in lower layers shows.
//!
//! Every lookup is `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` beneath
//! a layer's directory fd, so a symlink inside the image is never followed
//! (an ancestor that is a symlink in a layer hides the literal path there,
//! as it does in the merged image). Callers ask for literal paths
//! (`bin/sh` and `usr/bin/sh` both, for a merged-`/usr` image); a final
//! component that is a symlink counts as present. Anything this module
//! cannot read as described is "unknown", never a guess.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::FileType;

use super::FsOpError;
use super::resolve::{DIR_RDONLY, PATH_NOFOLLOW, fstat, open_beneath, open_dir_nosymlink};
use crate::path::NormPath;

/// The layer directories of one image, top-most first, opened.
pub struct Layers {
    dirs: Vec<OwnedFd>,
}

/// The xattrs that mark an overlay directory opaque.
const OPAQUE: &[&str] = &["trusted.overlay.opaque", "user.overlay.opaque"];

impl Layers {
    /// Open `dirs` (absolute, normalized, top-most first), refusing a
    /// symlink in any component.
    ///
    /// # Errors
    ///
    /// The first directory that cannot be opened.
    pub fn open(dirs: &[NormPath]) -> Result<Self, FsOpError> {
        let mut out = Vec::new();
        for d in dirs {
            out.push(open_dir_nosymlink(d)?);
        }
        Ok(Self { dirs: out })
    }

    /// Whether the image holds an entry at `rel` (a relative path with no
    /// `.` or `..`); `None` when that cannot be told.
    pub fn contains(&self, rel: &str) -> Option<bool> {
        let parts: Vec<&str> = rel.split('/').collect();
        if parts
            .iter()
            .any(|p| p.is_empty() || *p == "." || *p == "..")
        {
            return None;
        }
        for layer in &self.dirs {
            match lookup(layer.as_fd(), &parts) {
                Lookup::Present => return Some(true),
                Lookup::Hidden => return Some(false),
                Lookup::Absent => {}
                Lookup::Unknown => return None,
            }
        }
        Some(false)
    }
}

enum Lookup {
    /// This layer has the entry.
    Present,
    /// This layer hides it from every lower one.
    Hidden,
    /// This layer says nothing about it.
    Absent,
    Unknown,
}

fn is_whiteout(fd: BorrowedFd<'_>) -> Option<bool> {
    let st = fstat(fd).ok()?;
    Some(FileType::from_raw_mode(st.st_mode) == FileType::CharacterDevice && st.st_rdev == 0)
}

fn is_opaque(layer: BorrowedFd<'_>, rel: &str) -> Option<bool> {
    let fd = open_beneath(layer, rel, DIR_RDONLY, "layer directory").ok()?;
    for name in OPAQUE {
        let mut buf = [0u8; 4];
        match rustix::fs::fgetxattr(&fd, *name, &mut buf) {
            Ok(n) if &buf[..n] == b"y" => return Some(true),
            Ok(_) => {}
            Err(rustix::io::Errno::NODATA) => {}
            // No xattr support, or not permitted: not knowable.
            Err(_) => return None,
        }
    }
    Some(false)
}

/// What one layer says about `parts`.
fn lookup(layer: BorrowedFd<'_>, parts: &[&str]) -> Lookup {
    // Ancestors first: a whiteout, a non-directory or a symlink hides the
    // path; an opaque directory hides lower layers once this layer lacks it.
    let mut opaque = false;
    for i in 1..parts.len() {
        let anc = parts[..i].join("/");
        match open_beneath(layer, &anc, PATH_NOFOLLOW, "layer entry") {
            Ok(fd) => {
                let Ok(st) = fstat(fd.as_fd()) else {
                    return Lookup::Unknown;
                };
                match FileType::from_raw_mode(st.st_mode) {
                    FileType::Directory => match is_opaque(layer, &anc) {
                        Some(o) => opaque |= o,
                        None => return Lookup::Unknown,
                    },
                    // A whiteout, a file or a symlink where a directory
                    // was: nothing beneath it shows from here down.
                    _ => return Lookup::Hidden,
                }
            }
            Err(FsOpError::NotFound { .. }) => {
                return if opaque {
                    Lookup::Hidden
                } else {
                    Lookup::Absent
                };
            }
            Err(_) => return Lookup::Unknown,
        }
    }
    match open_beneath(layer, &parts.join("/"), PATH_NOFOLLOW, "layer entry") {
        Ok(fd) => match is_whiteout(fd.as_fd()) {
            Some(true) => Lookup::Hidden,
            Some(false) => Lookup::Present,
            None => Lookup::Unknown,
        },
        Err(FsOpError::NotFound { .. }) if opaque => Lookup::Hidden,
        Err(FsOpError::NotFound { .. }) => Lookup::Absent,
        Err(_) => Lookup::Unknown,
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]
mod tests {
    use super::*;

    fn np(p: &std::path::Path) -> NormPath {
        NormPath::parse(p.to_str().unwrap()).unwrap()
    }

    fn file(p: &std::path::Path) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"").unwrap();
    }

    /// Two layers: the upper one adds curl and replaces `bin` with a
    /// symlink; a whiteout (when mknod is permitted) removes wget.
    #[test]
    fn the_top_most_layer_that_knows_decides() {
        let t = tempfile::tempdir().unwrap();
        let (upper, lower) = (t.path().join("upper"), t.path().join("lower"));
        file(&lower.join("bin/sh"));
        file(&lower.join("usr/bin/wget"));
        file(&lower.join("opt/x/tool"));
        file(&upper.join("usr/bin/curl"));
        std::os::unix::fs::symlink("usr/bin", upper.join("bin")).unwrap();
        let layers = Layers::open(&[np(&upper), np(&lower)]).unwrap();
        assert_eq!(layers.contains("usr/bin/curl"), Some(true));
        assert_eq!(layers.contains("usr/bin/wget"), Some(true));
        assert_eq!(layers.contains("opt/x/tool"), Some(true));
        // `bin` is a symlink in the upper layer: the literal path is gone.
        assert_eq!(layers.contains("bin/sh"), Some(false));
        assert_eq!(layers.contains("usr/bin/nope"), Some(false));
        assert_eq!(layers.contains("../etc/passwd"), None);
        // A whiteout needs mknod (CAP_MKNOD): checked where it is allowed.
        let bin = std::fs::File::open(upper.join("usr/bin")).unwrap();
        if rustix::fs::mknodat(
            &bin,
            "wget",
            FileType::CharacterDevice,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .is_ok()
        {
            assert_eq!(layers.contains("usr/bin/wget"), Some(false));
        }
    }
}
