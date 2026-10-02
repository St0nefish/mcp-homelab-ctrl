//! Component-based path and dataset-name newtypes.
//!
//! Chunk c8 of the filesystem foundation build. A **pure** module: no I/O, no
//! async, no `SshRunner`. It exists so that everything downstream — the path
//! guard in [`crate::fs::guard`], the backends, the snapshot-id newtype —
//! works on a `Vec<String>` of *components* rather than on a raw string.
//!
//! ## Why components, not strings
//!
//! String-prefix reasoning about paths is wrong in a way that is easy to miss:
//! `"/tankX".starts_with("/tank")` is `true`, so a string-prefix deny rule for
//! `/tank` silently swallows `/tankX`, and — worse in the other direction — a
//! string-prefix *allow* rule for `/tank` admits `/tankXYZ`. Splitting into
//! components once, at the boundary, makes every later comparison
//! component-wise by construction. See `docs/operation-safety-architecture.md`
//! §8.
//!
//! ## Why `..` is rejected rather than resolved
//!
//! Lexical resolution of `..` is *wrong under symlinks*: for a symlink
//! `/a/b -> /c/d`, `/a/b/../e` lexically resolves to `/a/e` but actually
//! refers to `/c/e`. A guard that resolves lexically would therefore evaluate
//! its rules against a path that is not the one the remote kernel will act on.
//! Resolving correctly needs a remote `realpath` — I/O, which this module must
//! not do. So `..` is rejected outright, following the
//! `has_parent_dir_component` precedent in `hlctrl-deploy`'s `config.rs`
//! (fixes #229/#150 there).
//!
//! Empty (`//`, trailing `/`) and `.` components *are* collapsed: unlike `..`
//! they mean exactly the same path under any symlink arrangement, so
//! collapsing them cannot change which object is named.

use std::fmt;

use crate::fs::error::FsError;

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// Maximum length of a whole path or dataset name, in bytes.
///
/// `PATH_MAX` on Linux is 4096; ZFS caps a dataset name at 255. Both are
/// checked against the *input*, before normalisation, so a pathological input
/// cannot be normalised down into acceptance.
const MAX_PATH_LEN: usize = 4096;

/// Maximum length of a whole ZFS dataset name, in bytes (`ZFS_MAX_DATASET_NAME_LEN`).
const MAX_DATASET_LEN: usize = 255;

/// Maximum number of components either newtype will hold.
///
/// Nothing legitimate on an administered node comes close; the cap only bounds
/// the O(segments x components) table the guard's glob matcher fills.
const MAX_COMPONENTS: usize = 64;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a path or dataset name was refused.
///
/// Every variant is a *refusal*, never a repair: §4.3 of the design doc says
/// fail closed, never sanitize. Nothing here strips a character and continues.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    /// The input was empty, or normalised away to nothing (`"///"`, `"/./."`).
    #[error("invalid {kind}: must not be empty")]
    Empty { kind: &'static str },

    /// A path was not absolute. Remote paths always are; a relative one has no
    /// meaning without a working directory the guard cannot see.
    #[error("invalid path {value:?}: must be absolute (start with '/')")]
    Relative { value: String },

    /// A dataset name started with `/`. ZFS dataset names are never absolute
    /// paths; accepting one would let a path be evaluated in the dataset
    /// namespace, whose rules are evaluated separately.
    #[error("invalid dataset name {value:?}: must not start with '/'")]
    Absolute { value: String },

    /// A `..` component. Not resolved — see the module docs.
    #[error("invalid {kind} {value:?}: must not contain '..' components")]
    ParentDir { kind: &'static str, value: String },

    /// A byte that has no business in a remote path: NUL (terminates the
    /// string inside every C API on the far side) or a control character
    /// (mangles the line-oriented output every backend parser reads back).
    #[error("invalid {kind} {value:?}: must not contain NUL or control characters")]
    ControlChar { kind: &'static str, value: String },

    /// A dataset component outside the ZFS name character set.
    #[error(
        "invalid dataset name {value:?}: component {component:?} must match [A-Za-z0-9_.:-]+ \
         (space permitted, no leading '-')"
    )]
    DatasetComponent { value: String, component: String },

    /// The input exceeded [`MAX_PATH_LEN`] / [`MAX_DATASET_LEN`], or
    /// [`MAX_COMPONENTS`].
    #[error("invalid {kind} {value:?}: too long ({detail})")]
    TooLong {
        kind: &'static str,
        value: String,
        detail: String,
    },
}

/// A rejected path is a refusal to act on a caller-named target, which is what
/// [`FsError::Denied`] means — not [`FsError::Parse`], which is reserved for
/// mis-parsing a *backend tool's* output.
impl From<PathError> for FsError {
    fn from(e: PathError) -> Self {
        FsError::Denied(e.to_string())
    }
}

// ---------------------------------------------------------------------------
// normalize
// ---------------------------------------------------------------------------

/// Split `input` on `/` into components, collapsing empty and `.` components
/// and rejecting any `..` component.
///
/// This is the single normalisation used by both newtypes, so a path and a
/// dataset name can never disagree about what a component is. It performs no
/// case folding — Linux paths are case-sensitive, and the guard handles case
/// at match time instead (see [`crate::fs::guard`]).
///
/// `kind` only names the input in error messages (`"path"` / `"dataset name"`).
pub fn normalize(kind: &'static str, input: &str) -> Result<Vec<String>, PathError> {
    if input.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(PathError::ControlChar {
            kind,
            value: input.to_string(),
        });
    }

    let mut out = Vec::new();
    for component in input.split('/') {
        match component {
            // `//`, a trailing `/`, or a leading `/` on an absolute path.
            "" => continue,
            // `.` is the same directory under any symlink arrangement.
            "." => continue,
            ".." => {
                return Err(PathError::ParentDir {
                    kind,
                    value: input.to_string(),
                });
            }
            other => out.push(other.to_string()),
        }
    }

    if out.len() > MAX_COMPONENTS {
        return Err(PathError::TooLong {
            kind,
            value: input.to_string(),
            detail: format!("{} components, max {MAX_COMPONENTS}", out.len()),
        });
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// NormPath
// ---------------------------------------------------------------------------

/// An absolute POSIX path, held as its normalised components.
///
/// Construction is the only way in, so every `NormPath` in the program is
/// already `..`-free and already split. The root path `/` is representable and
/// has zero components.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NormPath {
    components: Vec<String>,
}

impl NormPath {
    /// Parse an absolute path.
    ///
    /// Rejects relative paths, `..` components, NUL/control characters, and
    /// anything over [`MAX_PATH_LEN`] bytes. Collapses `//`, trailing `/` and
    /// `.`.
    pub fn parse(input: &str) -> Result<Self, PathError> {
        if input.is_empty() {
            return Err(PathError::Empty { kind: "path" });
        }
        if input.len() > MAX_PATH_LEN {
            return Err(PathError::TooLong {
                kind: "path",
                value: input.to_string(),
                detail: format!("{} bytes, max {MAX_PATH_LEN}", input.len()),
            });
        }
        if !input.starts_with('/') {
            return Err(PathError::Relative {
                value: input.to_string(),
            });
        }
        Ok(Self {
            components: normalize("path", input)?,
        })
    }

    /// The normalised components, root first. Empty for `/`.
    pub fn components(&self) -> &[String] {
        &self.components
    }

    /// Number of components. `/` is 0, `/tank` is 1, `/tank/data` is 2.
    pub fn depth(&self) -> usize {
        self.components.len()
    }

    /// The final component, or `None` for the root.
    pub fn file_name(&self) -> Option<&str> {
        self.components.last().map(String::as_str)
    }

    /// The parent path, or `None` when there is no meaningful parent — the
    /// root itself and any depth-1 path such as `/data`.
    ///
    /// A depth-1 path answers `None` rather than the root on purpose, and it
    /// is the same rule [`DatasetName::parent`] applies to a pool root. The
    /// root is not a useful *scope*: every rule in [`crate::fs::guard`] covers
    /// its whole subtree, so a caller that walks up to a parent to derive a
    /// scope — "the directory the siblings of this object live in" — and
    /// reaches the root has derived "every path on the node". Answering `None`
    /// makes that caller handle the case instead of silently widening.
    pub fn parent(&self) -> Option<NormPath> {
        if self.components.len() <= 1 {
            return None;
        }
        Some(NormPath {
            components: self.components[..self.components.len() - 1].to_vec(),
        })
    }
}

impl fmt::Display for NormPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.components.is_empty() {
            return f.write_str("/");
        }
        for component in &self.components {
            write!(f, "/{component}")?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// DatasetName
// ---------------------------------------------------------------------------

/// A ZFS dataset (or btrfs subvolume) name, held as its normalised components.
///
/// `tank/services/media` is three components. Never absolute, never empty.
/// Each component is checked against the ZFS name character set — the logic is
/// copied from `is_valid_zfs_name` in `hlctrl-deploy`'s `config.rs`, minus `/`
/// (which is the separator here, not a member of a component) and plus a
/// leading-`-` rejection, matching the CE-4 flag-injection guard in
/// [`crate::remote_cmd::validate_identifier`].
///
/// `@` is *not* in the set, so a snapshot id (`tank/data@pre-x`) can never be
/// mistaken for a dataset name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DatasetName {
    components: Vec<String>,
}

impl DatasetName {
    /// Parse a dataset name.
    ///
    /// Rejects absolute names, `..`, empty results, out-of-charset components,
    /// components starting with `-`, and anything over [`MAX_DATASET_LEN`]
    /// bytes.
    pub fn parse(input: &str) -> Result<Self, PathError> {
        if input.is_empty() {
            return Err(PathError::Empty {
                kind: "dataset name",
            });
        }
        if input.len() > MAX_DATASET_LEN {
            return Err(PathError::TooLong {
                kind: "dataset name",
                value: input.to_string(),
                detail: format!("{} bytes, max {MAX_DATASET_LEN}", input.len()),
            });
        }
        if input.starts_with('/') {
            return Err(PathError::Absolute {
                value: input.to_string(),
            });
        }

        let components = normalize("dataset name", input)?;
        if components.is_empty() {
            return Err(PathError::Empty {
                kind: "dataset name",
            });
        }
        for component in &components {
            if !is_valid_dataset_component(component) {
                return Err(PathError::DatasetComponent {
                    value: input.to_string(),
                    component: component.clone(),
                });
            }
        }

        Ok(Self { components })
    }

    /// The normalised components, pool first. Never empty.
    pub fn components(&self) -> &[String] {
        &self.components
    }

    /// Number of components. `tank` is 1, `tank/data` is 2.
    pub fn depth(&self) -> usize {
        self.components.len()
    }

    /// The pool (first) component.
    pub fn pool(&self) -> &str {
        // Guaranteed non-empty by `parse`.
        &self.components[0]
    }

    /// The parent dataset, or `None` for a pool root.
    pub fn parent(&self) -> Option<DatasetName> {
        if self.components.len() <= 1 {
            return None;
        }
        Some(DatasetName {
            components: self.components[..self.components.len() - 1].to_vec(),
        })
    }
}

impl fmt::Display for DatasetName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.components.join("/"))
    }
}

/// One component of a dataset name: `[A-Za-z0-9_.:-]+` plus space, not
/// starting with `-`.
///
/// This is the set ZFS itself accepts (alphanumerics plus underscore, hyphen,
/// colon, period and space), narrowed only by dropping the component separator
/// and by refusing a leading `-` so a name can never be read as a flag.
///
/// `:` and space were previously absent, which made this validator stricter
/// than ZFS and put it out of step with the snapshot-name validator in
/// [`crate::fs::model`], which already admitted `:`. The cost was not a clean
/// rejection at the boundary — it was silent: enumeration sites in
/// [`crate::fs::zfs_extras`] parsed each listing row into a `DatasetName` and
/// dropped the rows that failed, so a real dataset whose name contained `:`
/// vanished from a listing and `resolve_volume_for_path` answered with a
/// shorter matching *ancestor* instead of the right dataset. Those sites now
/// surface a parse failure instead of skipping it, and this set no longer
/// manufactures one for a name ZFS considers legal.
///
/// Space is safe to admit because nothing in this crate interpolates a dataset
/// name into a command string: every value reaches a command through
/// [`crate::remote_cmd::RemoteCmd`], which quotes it.
pub(crate) fn is_valid_dataset_component(s: &str) -> bool {
    !s.is_empty() && !s.starts_with('-') && s.chars().all(is_dataset_component_char)
}

/// Whether `c` may appear anywhere in a dataset component — the character set
/// of [`is_valid_dataset_component`], without its non-empty and leading-`-`
/// conditions.
pub(crate) fn is_dataset_component_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | ':' | ' ')
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // normalize
    // -----------------------------------------------------------------------

    #[test]
    fn normalize_collapses_empty_components() {
        assert_eq!(normalize("path", "/a//b").unwrap(), vec!["a", "b"]);
        assert_eq!(normalize("path", "///a///b///").unwrap(), vec!["a", "b"]);
    }

    #[test]
    fn normalize_collapses_trailing_slash() {
        assert_eq!(normalize("path", "/a/b/").unwrap(), vec!["a", "b"]);
        assert_eq!(
            normalize("path", "/a/b/").unwrap(),
            normalize("path", "/a/b").unwrap()
        );
    }

    #[test]
    fn normalize_collapses_dot_components() {
        assert_eq!(normalize("path", "/a/./b/.").unwrap(), vec!["a", "b"]);
        assert_eq!(normalize("path", "/./.").unwrap(), Vec::<String>::new());
    }

    #[test]
    fn normalize_rejects_parent_dir() {
        for input in ["/a/../b", "..", "/..", "/a/..", "/a/b/../../c", "../a"] {
            let err = normalize("path", input).unwrap_err();
            assert!(
                matches!(err, PathError::ParentDir { .. }),
                "{input:?} gave {err:?}"
            );
        }
    }

    #[test]
    fn normalize_does_not_reject_dotdot_inside_a_component() {
        // `..foo` and `a..b` are ordinary names, not parent-dir components.
        assert_eq!(
            normalize("path", "/..foo/a..b").unwrap(),
            vec!["..foo", "a..b"]
        );
        assert_eq!(normalize("path", "/...").unwrap(), vec!["..."]);
    }

    #[test]
    fn normalize_preserves_case() {
        assert_eq!(
            normalize("path", "/Tank/Docker").unwrap(),
            vec!["Tank", "Docker"]
        );
    }

    #[test]
    fn normalize_rejects_nul_and_control_chars() {
        for input in ["/a\0b", "/a\nb", "/a\tb", "/a\rb"] {
            let err = normalize("path", input).unwrap_err();
            assert!(
                matches!(err, PathError::ControlChar { .. }),
                "{input:?} gave {err:?}"
            );
        }
    }

    #[test]
    fn normalize_rejects_too_many_components() {
        let input = "/".to_string() + &vec!["a"; MAX_COMPONENTS + 1].join("/");
        let err = normalize("path", &input).unwrap_err();
        assert!(matches!(err, PathError::TooLong { .. }), "got {err:?}");
    }

    // -----------------------------------------------------------------------
    // NormPath
    // -----------------------------------------------------------------------

    #[test]
    fn norm_path_parses_absolute() {
        let p = NormPath::parse("/tank/services/media").unwrap();
        assert_eq!(p.components(), ["tank", "services", "media"]);
        assert_eq!(p.depth(), 3);
        assert_eq!(p.to_string(), "/tank/services/media");
    }

    #[test]
    fn norm_path_root_is_zero_components() {
        let p = NormPath::parse("/").unwrap();
        assert!(p.components().is_empty());
        assert_eq!(p.depth(), 0);
        assert_eq!(p.to_string(), "/");
        assert_eq!(p.file_name(), None);
        assert_eq!(p.parent(), None);
    }

    #[test]
    fn norm_path_rejects_relative() {
        for input in ["tank/data", "./tank", "a"] {
            let err = NormPath::parse(input).unwrap_err();
            assert!(
                matches!(err, PathError::Relative { .. }),
                "{input:?} gave {err:?}"
            );
        }
    }

    #[test]
    fn norm_path_rejects_empty() {
        assert!(matches!(
            NormPath::parse("").unwrap_err(),
            PathError::Empty { .. }
        ));
    }

    #[test]
    fn norm_path_rejects_parent_dir() {
        assert!(matches!(
            NormPath::parse("/tank/../etc").unwrap_err(),
            PathError::ParentDir { .. }
        ));
    }

    #[test]
    fn norm_path_rejects_over_length() {
        let input = "/".to_string() + &"a".repeat(MAX_PATH_LEN);
        assert!(matches!(
            NormPath::parse(&input).unwrap_err(),
            PathError::TooLong { .. }
        ));
    }

    #[test]
    fn norm_path_allows_spaces_and_unicode() {
        // Paths are not identifiers; only NUL/control bytes are refused here,
        // and quoting for the remote shell is `RemoteCmd`'s job.
        let p = NormPath::parse("/tank/my media/Ünïcode").unwrap();
        assert_eq!(p.components(), ["tank", "my media", "Ünïcode"]);
    }

    #[test]
    fn norm_path_parent_and_file_name() {
        let p = NormPath::parse("/tank/a/b").unwrap();
        assert_eq!(p.file_name(), Some("b"));
        assert_eq!(p.parent().unwrap().to_string(), "/tank/a");
        assert_eq!(
            NormPath::parse("/a/b")
                .unwrap()
                .parent()
                .unwrap()
                .to_string(),
            "/a"
        );
    }

    /// A depth-1 path has no parent worth deriving a scope from: answering
    /// the root would hand a caller "every path on the node".
    #[test]
    fn norm_path_parent_of_a_depth_one_path_is_none() {
        assert_eq!(NormPath::parse("/data").unwrap().parent(), None);
        assert_eq!(NormPath::parse("/").unwrap().parent(), None);
    }

    /// The two newtypes agree about where walking up stops: neither hands
    /// back a namespace-wide scope.
    #[test]
    fn norm_path_and_dataset_name_agree_on_where_parent_stops() {
        assert_eq!(NormPath::parse("/tank").unwrap().parent(), None);
        assert_eq!(DatasetName::parse("tank").unwrap().parent(), None);
        assert!(NormPath::parse("/tank/a").unwrap().parent().is_some());
        assert!(DatasetName::parse("tank/a").unwrap().parent().is_some());
    }

    /// Walking up from anywhere terminates, and never at a zero-component
    /// path — the value that would widen a derived rule to everything.
    #[test]
    fn norm_path_parent_chain_never_reaches_the_root() {
        let mut p = NormPath::parse("/a/b/c/d").unwrap();
        let mut steps = 0;
        while let Some(next) = p.parent() {
            assert!(next.depth() >= 1, "{next} has no components");
            p = next;
            steps += 1;
            assert!(steps < 16, "parent chain did not terminate");
        }
        assert_eq!(p.to_string(), "/a");
    }

    #[test]
    fn norm_path_display_round_trips_through_parse() {
        for input in ["/", "/tank", "/tank//data/", "/tank/./data"] {
            let p = NormPath::parse(input).unwrap();
            let reparsed = NormPath::parse(&p.to_string()).unwrap();
            assert_eq!(p, reparsed, "{input:?}");
        }
    }

    #[test]
    fn norm_path_distinguishes_sibling_prefixes() {
        // The whole reason for components: these three are distinct.
        let a = NormPath::parse("/tank").unwrap();
        let b = NormPath::parse("/tankX").unwrap();
        let c = NormPath::parse("/tank/x").unwrap();
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
        assert_eq!(a.components(), ["tank"]);
        assert_eq!(b.components(), ["tankX"]);
    }

    // -----------------------------------------------------------------------
    // DatasetName
    // -----------------------------------------------------------------------

    #[test]
    fn dataset_name_parses() {
        let d = DatasetName::parse("tank/services/media").unwrap();
        assert_eq!(d.components(), ["tank", "services", "media"]);
        assert_eq!(d.depth(), 3);
        assert_eq!(d.pool(), "tank");
        assert_eq!(d.to_string(), "tank/services/media");
    }

    #[test]
    fn dataset_name_rejects_absolute() {
        let err = DatasetName::parse("/tank/data").unwrap_err();
        assert!(matches!(err, PathError::Absolute { .. }), "got {err:?}");
    }

    #[test]
    fn dataset_name_rejects_empty() {
        assert!(matches!(
            DatasetName::parse("").unwrap_err(),
            PathError::Empty { .. }
        ));
        // Normalises away to nothing.
        assert!(matches!(
            DatasetName::parse(".").unwrap_err(),
            PathError::Empty { .. }
        ));
    }

    #[test]
    fn dataset_name_rejects_parent_dir() {
        assert!(matches!(
            DatasetName::parse("tank/../rpool").unwrap_err(),
            PathError::ParentDir { .. }
        ));
    }

    #[test]
    fn dataset_name_collapses_doubled_separators() {
        let d = DatasetName::parse("tank//data//").unwrap();
        assert_eq!(d.components(), ["tank", "data"]);
    }

    #[test]
    fn dataset_name_rejects_snapshot_id() {
        // `@` is outside the charset, so `tank/data@snap` can never be taken
        // for a dataset.
        let err = DatasetName::parse("tank/data@pre-x").unwrap_err();
        assert!(
            matches!(err, PathError::DatasetComponent { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn dataset_name_rejects_shell_metacharacters() {
        for input in ["tank/$(id)", "tank/a;b", "tank/a*", "tank/a|b"] {
            let err = DatasetName::parse(input).unwrap_err();
            assert!(
                matches!(err, PathError::DatasetComponent { .. }),
                "{input:?} gave {err:?}"
            );
        }
    }

    /// The charset is ZFS's, not a narrower guess at it: `:` and space are
    /// both legal in a real dataset name. They used to be refused here, which
    /// made a legitimate dataset unnameable and — worse — invisible, because
    /// the enumeration sites that build a `DatasetName` per listing row used
    /// to drop every row that failed to parse.
    #[test]
    fn dataset_name_accepts_colon_and_space_like_zfs_does() {
        let d = DatasetName::parse("tank/db:primary").unwrap();
        assert_eq!(d.components(), ["tank", "db:primary"]);

        let d = DatasetName::parse("tank/my data").unwrap();
        assert_eq!(d.components(), ["tank", "my data"]);
        assert_eq!(d.to_string(), "tank/my data");
    }

    /// The two name validators must agree about `:`; that they did not was
    /// the original symptom.
    #[test]
    fn colon_is_accepted_by_both_name_validators() {
        use crate::fs::guard::PathGuard;
        use crate::fs::model::{Backend, SnapshotId};

        assert!(DatasetName::parse("tank/db:primary").is_ok());
        SnapshotId::parse(Backend::Zfs, "tank/db:primary@deploy:1", &PathGuard::new()).unwrap();
    }

    #[test]
    fn dataset_name_rejects_leading_dash_component() {
        // CE-4 flag-injection guard: `zfs destroy -f` must not be reachable by
        // naming a dataset `-f`.
        let err = DatasetName::parse("tank/-f").unwrap_err();
        assert!(
            matches!(err, PathError::DatasetComponent { .. }),
            "got {err:?}"
        );
        assert!(DatasetName::parse("tank/a-f").is_ok());
    }

    #[test]
    fn dataset_name_rejects_over_length() {
        let input = "tank/".to_string() + &"a".repeat(MAX_DATASET_LEN);
        assert!(matches!(
            DatasetName::parse(&input).unwrap_err(),
            PathError::TooLong { .. }
        ));
    }

    #[test]
    fn dataset_name_parent() {
        let d = DatasetName::parse("tank/a/b").unwrap();
        assert_eq!(d.parent().unwrap().to_string(), "tank/a");
        assert_eq!(DatasetName::parse("tank").unwrap().parent(), None);
    }

    #[test]
    fn dataset_name_display_round_trips_through_parse() {
        for input in ["tank", "tank/data", "tank//data/", "tank/./data"] {
            let d = DatasetName::parse(input).unwrap();
            assert_eq!(d, DatasetName::parse(&d.to_string()).unwrap(), "{input:?}");
        }
    }

    // -----------------------------------------------------------------------
    // Error conversion
    // -----------------------------------------------------------------------

    #[test]
    fn path_error_converts_to_denied() {
        let err = NormPath::parse("/a/../b").unwrap_err();
        let fs: FsError = err.into();
        assert!(matches!(fs, FsError::Denied(_)), "got {fs:?}");
        assert!(fs.to_string().starts_with("Denied: "));
    }

    // -----------------------------------------------------------------------
    // Properties
    // -----------------------------------------------------------------------

    mod props {
        use proptest::prelude::*;

        use super::*;

        /// Adversarial path-ish strings: separators, dots, mixed case.
        fn path_strategy() -> impl Strategy<Value = String> {
            proptest::collection::vec(
                prop_oneof![
                    Just("/".to_string()),
                    Just("//".to_string()),
                    Just(".".to_string()),
                    Just("..".to_string()),
                    Just("docker".to_string()),
                    Just("DOCKER".to_string()),
                    Just("system".to_string()),
                    Just("tank".to_string()),
                    "[a-zA-Z0-9._-]{1,6}",
                ],
                0..8,
            )
            .prop_map(|parts| format!("/{}", parts.join("/")))
        }

        proptest! {
            #![proptest_config(proptest::test_runner::Config {
                cases: 10_000,
                ..Default::default()
            })]

            /// Property 5 of the chunk contract: normalisation is idempotent.
            /// Re-parsing a `NormPath`'s own `Display` yields the same
            /// components — so no downstream code can normalise "twice" and
            /// get a different answer than the guard evaluated.
            #[test]
            fn normalize_is_idempotent(input in path_strategy()) {
                if let Ok(p) = NormPath::parse(&input) {
                    let again = NormPath::parse(&p.to_string())
                        .expect("a NormPath's Display must re-parse");
                    prop_assert_eq!(p.components(), again.components());
                    prop_assert_eq!(p.to_string(), again.to_string());
                }
            }

            /// No accepted path retains a `..`, `.` or empty component,
            /// whatever the input looked like.
            #[test]
            fn accepted_paths_have_no_traversal_components(input in path_strategy()) {
                if let Ok(p) = NormPath::parse(&input) {
                    for c in p.components() {
                        prop_assert_ne!(c.as_str(), "..");
                        prop_assert_ne!(c.as_str(), ".");
                        prop_assert!(!c.is_empty());
                    }
                }
            }

            /// Any input containing a `..` component is refused, never
            /// resolved.
            #[test]
            fn parent_dir_is_always_refused(input in path_strategy()) {
                let has_parent = input.split('/').any(|c| c == "..");
                if has_parent {
                    prop_assert!(NormPath::parse(&input).is_err(), "{}", input);
                }
            }

            /// Every accepted `DatasetName` component is inside the ZFS
            /// charset, so nothing that reaches a command line can carry a
            /// shell metacharacter or a leading `-`.
            #[test]
            fn accepted_dataset_components_are_in_charset(input in "[^\0]{0,40}") {
                if let Ok(d) = DatasetName::parse(&input) {
                    for c in d.components() {
                        prop_assert!(is_valid_dataset_component(c), "{}", c);
                    }
                    prop_assert!(!d.components().is_empty());
                }
            }
        }
    }
}
