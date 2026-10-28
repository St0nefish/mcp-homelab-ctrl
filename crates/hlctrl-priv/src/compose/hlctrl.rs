//! `.hlctrl.yaml`: editable configuration that lives in the project tree.
//!
//! A `.hlctrl.yaml` in a directory under a projects root tells the helper
//! where to look for compose projects below that directory. Anything that can
//! write the tree (the file tools included) can write it, so it carries
//! **discovery hints only**. It never holds a setting that widens what the
//! helper may do: roots, `allow_paths`/`block_paths`, the secrets floors, bind
//! grants and every other privilege stay in the node policy, which the
//! controller cannot write. A directory found through a hint is judged by the
//! same floors and bind checks as one found without it.
//!
//! ```yaml
//! version: 1
//! discover:
//!   search:
//!     - path: boxes            # default "."; relative to this file's directory
//!       depth: 1               # default 1; levels below `path`
//!     - path: staging/projects
//!       depth: 2
//!   ignore:                    # relative to this file's directory; every search skips them
//!     - boxes/_template
//! ```
//!
//! - **Defaults.** `discover: {}` searches `.` to depth 1. A `search` entry
//!   without `path` is `.`, without `depth` is 1. A file without a `discover`
//!   key (or with a null one) searches nothing, so the file can carry other
//!   settings later.
//! - **Where it is read.** In every top-level directory under a projects root
//!   (a project directory, a group directory, or both), and in any directory
//!   a search reaches. A directory no search reaches is never looked into, so
//!   a file deeper than its ancestors' searches has no effect. A `path` that
//!   does not exist is skipped without a report: it may simply not exist yet.
//! - **Nearest wins for `search`; `ignore` accumulates.** A reached
//!   directory's own `search` replaces the inherited one for its subtree,
//!   counted from that directory; its `ignore` entries are added to the
//!   inherited ones.
//! - **Untrusted input.** Only a regular file of at most [`FILE_MAX`] bytes,
//!   reached without a symlink and opened through a verified `O_PATH` handle
//!   (never a device or FIFO), with no YAML anchor or alias: any word that
//!   starts with `&` or `*` refuses the file, even in a comment or string, so
//!   the check needs no model of YAML quoting that could be got wrong. The
//!   parser also limits alias expansion itself. A file that is not valid, or has a
//!   `path` or `ignore` entry that is not a plain relative path, applies
//!   **nothing** (never half) and is reported. Unknown keys are ignored, so a
//!   newer file still works on an older helper.
//! - **Resource limits, not layout assumptions.** A search goes at most
//!   [`DEPTH_MAX`] levels below the top-level directory (`path` components
//!   count), reads at most [`ENTRIES_MAX`] directory entries and parses at most
//!   [`PARSES_MAX`] files; a search that hits a limit is reported. It never
//!   enters a hidden, built-in ignored or `secrets` directory.

use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::OFlags;
use serde::Deserialize;

use crate::fsops::FsOpError;
use crate::fsops::edit::{Verified, read_bounded};
use crate::fsops::resolve::{PATH_NOFOLLOW, fstat, open_beneath};
use crate::proto::types::RelPath;

/// The file's name.
pub const FILE_NAME: &str = ".hlctrl.yaml";
/// The most bytes read from one file.
pub const FILE_MAX: u64 = 64 * 1024;
/// The deepest a search goes below a top-level directory.
pub const DEPTH_MAX: usize = 8;
/// The most directory entries one search reads.
pub const ENTRIES_MAX: usize = 4096;
/// A `search` entry's depth when it names none.
pub const DEFAULT_DEPTH: usize = 1;
/// The most files one search parses (each compose file read for its `name:`,
/// each `.hlctrl.yaml`): parsing is what costs, and the files are writable by
/// whoever can write the tree.
pub const PARSES_MAX: usize = 256;
/// The most bytes read from a compose file found by a search, for its `name:`.
pub const NESTED_NAME_FILE_MAX: u64 = 256 * 1024;

/// One place to search and how far below it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Search {
    /// Relative to the file's directory; [`RelPath::root`] for the directory
    /// itself.
    pub path: RelPath,
    /// Levels below `path`; at most [`DEPTH_MAX`].
    pub depth: usize,
}

/// The parsed `discover` section.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discover {
    pub search: Vec<Search>,
    /// Relative to the file's directory.
    pub ignore: Vec<RelPath>,
}

/// What reading a directory's `.hlctrl.yaml` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Marker {
    /// No file.
    Absent,
    /// A file whose `discover` section (or lack of one) applies.
    Present(Discover),
    /// A file that applies nothing, and why.
    Bad(String),
}

#[derive(Debug, Default, Deserialize)]
struct RawFile {
    #[serde(default)]
    discover: Option<RawDiscover>,
}

#[derive(Debug, Default, Deserialize)]
struct RawDiscover {
    #[serde(default)]
    search: Option<Vec<RawSearch>>,
    #[serde(default)]
    ignore: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RawSearch {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    depth: Option<i64>,
}

/// Whether `text` holds a word that begins with `&` or `*`: a YAML anchor
/// (`&name`) or alias (`*name`) as far as any parser could read one.
///
/// Deliberately stateless, with no notion of quotes, comments or block
/// scalars: tracking them is where a hand-written lexer goes wrong (a `'`
/// inside a plain scalar is not a quote), and a miss would let an alias
/// through. An anchor or alias is always the first character of a word, after
/// whitespace, a line start or a flow indicator, so this cannot be bypassed.
/// The price is refusing text that merely has such a word in a comment or a
/// string (`# & note`, `"a & b"`); `a&b` and `a*b` are data and pass.
fn has_anchor_or_alias(text: &str) -> bool {
    let mut prev = '\n';
    for c in text.chars() {
        if matches!(c, '&' | '*') && word_start(prev) {
            return true;
        }
        prev = c;
    }
    false
}

/// Whether a word can begin after `prev`.
fn word_start(prev: char) -> bool {
    prev.is_whitespace() || matches!(prev, '[' | '{' | ',' | ':' | '-' | '?' | '!' | '"' | '\'')
}

/// Parse the text of a `.hlctrl.yaml`.
pub fn parse(text: &str) -> Marker {
    if has_anchor_or_alias(text) {
        return Marker::Bad("contains a YAML anchor or alias".into());
    }
    let raw: RawFile = match serde_yaml_ng::from_str(text) {
        Ok(r) => r,
        Err(e) => return Marker::Bad(format!("not valid YAML: {e}")),
    };
    let Some(d) = raw.discover else {
        return Marker::Present(Discover::default());
    };
    let plain = |entry: &str, what: &str| {
        RelPath::parse(entry)
            .map_err(|_| format!("{what} {entry:?} is not a relative path beneath the directory"))
    };
    let mut ignore = Vec::new();
    for entry in &d.ignore {
        match plain(entry, "discover.ignore entry") {
            Ok(p) if !p.is_root() => ignore.push(p),
            Ok(_) => return Marker::Bad("discover.ignore entry \".\" ignores everything".into()),
            Err(e) => return Marker::Bad(e),
        }
    }
    let mut search = Vec::new();
    match d.search {
        None => search.push(Search {
            path: RelPath::root(),
            depth: DEFAULT_DEPTH,
        }),
        Some(list) => {
            for s in list {
                let path = match s.path.as_deref() {
                    None => RelPath::root(),
                    Some(p) => match plain(p, "discover.search path") {
                        Ok(p) => p,
                        Err(e) => return Marker::Bad(e),
                    },
                };
                let depth = s
                    .depth
                    .unwrap_or(DEFAULT_DEPTH as i64)
                    .clamp(0, DEPTH_MAX as i64) as usize;
                search.push(Search { path, depth });
            }
        }
    }
    Marker::Present(Discover { search, ignore })
}

/// Read the regular file `rel` in `dir` the way every helper read of a file
/// the tree can change is done (§6.1): opened `O_PATH` and without a symlink,
/// `fstat`ed, refused unless it is a regular file with one link, and only
/// then reopened for I/O (never `O_NOCTTY`-less, never a device or FIFO),
/// bounded to `max` bytes. `Ok(None)` when it does not exist.
///
/// # Errors
///
/// Why it could not be read, for a report.
pub fn read_regular(
    dir: &OwnedFd,
    rel: &str,
    what: &'static str,
    max: u64,
) -> Result<Option<Vec<u8>>, String> {
    let path_fd = match open_beneath(dir.as_fd(), rel, PATH_NOFOLLOW, what) {
        Ok(fd) => fd,
        Err(FsOpError::NotFound { .. }) => return Ok(None),
        Err(e) => return Err(format!("cannot open: {e}")),
    };
    let st = fstat(path_fd.as_fd()).map_err(|e| format!("cannot stat: {e}"))?;
    let verified = Verified::regular(path_fd, st, what).map_err(|e| e.to_string())?;
    let fd = verified
        .reopen(OFlags::RDONLY | OFlags::NONBLOCK)
        .map_err(|e| format!("cannot open: {e}"))?;
    read_bounded(fd.as_fd(), what, max)
        .map(Some)
        .map_err(|e| format!("cannot read: {e}"))
}

/// Read `dir`'s `.hlctrl.yaml`.
pub fn read(dir: &OwnedFd) -> Marker {
    match read_regular(dir, FILE_NAME, "hlctrl file", FILE_MAX) {
        Ok(None) => Marker::Absent,
        Err(why) => Marker::Bad(why),
        Ok(Some(bytes)) => match std::str::from_utf8(&bytes) {
            Ok(text) => parse(text),
            Err(_) => Marker::Bad("not UTF-8".into()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn present(text: &str) -> Discover {
        match parse(text) {
            Marker::Present(d) => d,
            m => panic!("{m:?}"),
        }
    }

    fn rel(s: &str) -> RelPath {
        RelPath::parse(s).unwrap()
    }

    #[test]
    fn a_file_without_discover_searches_nothing() {
        assert_eq!(present(""), Discover::default());
        assert_eq!(present("version: 1\n"), Discover::default());
        assert_eq!(present("discover:\n"), Discover::default());
    }

    #[test]
    fn an_empty_discover_searches_here_to_the_default_depth() {
        let d = present("discover: {}\n");
        assert_eq!(
            d.search,
            [Search {
                path: RelPath::root(),
                depth: DEFAULT_DEPTH
            }]
        );
    }

    #[test]
    fn search_entries_have_their_own_depth_and_defaults() {
        let d = present(
            "version: 1\ndiscover:\n  search:\n    - path: boxes\n      depth: 2\n    - path: a/b\n    - depth: 3\n  ignore:\n    - boxes/_template\n",
        );
        assert_eq!(
            d.search,
            [
                Search {
                    path: rel("boxes"),
                    depth: 2
                },
                Search {
                    path: rel("a/b"),
                    depth: 1
                },
                Search {
                    path: RelPath::root(),
                    depth: 3
                },
            ]
        );
        assert_eq!(d.ignore, [rel("boxes/_template")]);
    }

    #[test]
    fn depth_is_clamped_to_the_limit_and_never_negative() {
        let at =
            |s: &str| present(&format!("discover:\n  search:\n    - depth: {s}\n")).search[0].depth;
        assert_eq!(at("999"), DEPTH_MAX);
        assert_eq!(at("-3"), 0);
        assert_eq!(at("0"), 0);
    }

    #[test]
    fn unknown_keys_and_sections_are_ignored() {
        let d = present(
            "future: true\nlater:\n  x: 1\ndiscover:\n  new_key: x\n  search:\n    - path: p\n      extra: 1\n",
        );
        assert_eq!(d.search[0].path, rel("p"));
    }

    #[test]
    fn json_is_accepted_as_yaml() {
        let d = present(r#"{"discover": {"search": [{"path": "boxes", "depth": 1}]}}"#);
        assert_eq!(d.search[0].path, rel("boxes"));
    }

    #[test]
    fn a_bad_file_applies_nothing() {
        for bad in [
            "discover: [",
            "discover:\n  search:\n    - depth: deep\n",
            "discover:\n  search: nope\n",
        ] {
            assert!(matches!(parse(bad), Marker::Bad(_)), "{bad:?}");
        }
        for path in ["/abs", "../up", "a/../b", ""] {
            let text = format!("discover:\n  search:\n    - path: {path:?}\n");
            assert!(matches!(parse(&text), Marker::Bad(_)), "path {path:?}");
            let text = format!("discover:\n  ignore:\n    - {path:?}\n");
            assert!(matches!(parse(&text), Marker::Bad(_)), "ignore {path:?}");
        }
        assert!(matches!(
            parse("discover:\n  ignore:\n    - .\n"),
            Marker::Bad(_)
        ));
    }

    #[test]
    fn anchors_and_aliases_are_refused_however_they_are_hidden() {
        for bad in [
            "a: &x [1]\ndiscover: {}\n",
            "a: &x [1]\nb: *x\n",
            "discover:\n  search:\n    - &p {path: a}\n    - *p\n",
            "discover:\n  ignore: [*x]\n",
            "x:\n  - *y\n",
            // A quote inside a plain scalar is data, not a quoted string: the
            // anchor and alias after it are real.
            "c: q 'w\na: &x [1,2]\nb: *x\n",
            // Inside a block scalar the parser reads text, but the check
            // does not try to be clever.
            "x: |\n  'foo\na: &y [1]\nb: *y\n",
            "a: !!seq &z [1]\n",
        ] {
            assert!(
                matches!(parse(bad), Marker::Bad(m) if m.contains("anchor")),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_word_that_merely_contains_an_indicator_is_data() {
        for ok in [
            "discover:\n  ignore: [a&b, c*d, \"e&f\"]\n",
            "name: a-b_c\ndiscover: {}\n",
        ] {
            assert!(matches!(parse(ok), Marker::Present(_)), "{ok:?}");
        }
    }

    #[test]
    fn a_word_starting_with_an_indicator_is_refused_even_in_a_comment_or_string() {
        // The price of a check that cannot be bypassed.
        for refused in [
            "# & note\ndiscover: {}\n",
            "discover: {} # *later\n",
            "name: \"a & b\"\ndiscover: {}\n",
        ] {
            assert!(matches!(parse(refused), Marker::Bad(_)), "{refused:?}");
        }
    }
}
