//! The path guard: a **pure** policy module — no I/O, no async, no `SshRunner`
//! — evaluated before any command is built.
//!
//! The governing contract is `docs/operation-safety-architecture.md` §8; this
//! module is that section made executable.
//!
//! ## The model
//!
//! **Default-deny, an allow-list that inherits, a block-list that overrides
//! it.** Reachability is a property of configuration, not of shape: there is
//! no depth rule, no "pool roots are special" rule, and no notion of how far
//! from a pool root a target sits.
//!
//! - An **allow** entry admits the object it names *and every descendant of
//!   it, at any depth*. Allowing `fast/docker/data` admits
//!   `fast/docker/data/hl-ctrl/db/wal`.
//! - A **block** entry refuses the object it names and every descendant.
//!   Blocking `fast/docker/data/hl-ctrl` refuses that subtree even though
//!   `fast/docker/data` is allowed.
//! - **Any block covering the target denies it**, whatever allow entries also
//!   cover it and whatever shape either was written in. A block is not
//!   outranked by a deeper allow, and a `**` segment does not weaken it:
//!   `block_datasets: ["**/secrets"]` refuses `fast/apps/secrets` even under
//!   `allow_datasets: ["fast/apps"]`. This is a safety deny-list, so the rule
//!   states in one sentence, cannot be got the wrong way round, and fails
//!   safe. The price is that an allowed exception cannot be carved *inside* a
//!   blocked subtree — to reach one object under a block, narrow the block.
//! - **Specificity resolves nothing but which block is named.** Every allow
//!   covering a target says the same thing, so there is no allow-vs-allow
//!   contest to settle; specificity picks the most informative block for a
//!   denial message and does not touch the decision. Resolution is therefore
//!   independent of insertion order and of pattern shape.
//! - **Nothing matched?** The fallthrough is the *only* place the operation
//!   class enters the decision; see below.
//!
//! ## Reads are broad, mutations are default-deny
//!
//! The allow/block resolution above is identical for every [`Operation`].
//! Only the fallthrough differs, and the difference is deliberate:
//!
//! | Operation class | Target matches no configured entry |
//! |---|---|
//! | [`Operation::Enumerate`], [`Operation::Read`] | **Permitted** |
//! | [`Operation::Snapshot`], [`Operation::Mutate`], [`Operation::Destroy`] | **Refused** |
//!
//! This is non-obvious, so it is worth stating why. Enumeration surfaces
//! (`hlctrl storage`, `homelab_dataset_list`) exist to answer *what is out
//! there* across the whole fleet, including the datasets nobody has written a
//! rule about yet. Making reads default-deny would make those surfaces report
//! an empty fleet until every dataset had been enumerated in configuration —
//! the tool would be useless exactly when it is most needed, and an operator
//! would work around it by allowing everything. A read is also recoverable in
//! a way a `zfs destroy` is not. So reads stay broad with a narrow deny, and
//! the block-list is what narrows them; mutations stay closed until something
//! opens them.
//!
//! ## What no configuration can lift
//!
//! [`ALWAYS_BLOCKED`] is consulted **first** and returns before any configured
//! entry is reachable. It is small on purpose — the allow-list is what keeps
//! objects out of reach, and a compiled-in table is not the place to encode
//! policy. What is in it is there because a *broad* allow entry would
//! otherwise sweep it in:
//!
//! - `**/docker/system/**` (both namespaces) — dockerd's own datasets. Their
//!   numeric snapshots are live clone origins for the image layers of running
//!   containers; destroying one breaks the image store. An operator allowing
//!   `fast/**` is allowing their own data, not dockerd's internals, and this
//!   rule is what makes the two separable without them having to know.
//! - `/run/secrets/**` — where a Docker secret is bind-mounted. §7: secret
//!   paths are never readable, by any tool.
//!
//! ## The two namespaces
//!
//! [`Namespace::Path`] and [`Namespace::Dataset`] are evaluated
//! independently: an entry written in one never matches a target in the
//! other, because working out which dataset is mounted at a path requires
//! reading the node, which a pure module cannot do. Rules that need to cover
//! the same object in both namespaces therefore ship in pairs.
//!
//! ## Literal entries and pattern entries
//!
//! An entry is written in one of two languages, and the caller says which:
//!
//! - [`PathGuardBuilder::allow_literal`] / [`block_literal`] take a **value**.
//!   Every component is matched exactly as given, so `*`, `**`, `?` and `[`
//!   are ordinary filename characters. This is what a caller holding a
//!   mountpoint, a dataset name or a subvolume path out of a config file
//!   wants.
//! - [`PathGuardBuilder::allow_pattern`] / [`block_pattern`] take a
//!   **component-glob expression**, in which `*` matches one whole component
//!   and `**` matches zero or more. This is what an operator's `fs_rules:`
//!   block is written in, and what [`ALWAYS_BLOCKED`] uses for itself.
//!
//! A **block** pattern additionally accepts wildcards *inside* a component:
//! `*` for any run of characters and `?` for exactly one, so
//! `block_paths: ["/**/*.env"]` refuses every `.env`-suffixed file at any
//! depth, including a new one nobody listed. `*` matches the empty string and
//! a leading `.`, so `*.env` covers `.env` itself and `.env.*` covers
//! `.env.web`: a block over-matches dotfiles rather than missing them. Allow
//! and redact patterns refuse an in-component `*`
//! ([`PatternError::InComponentWildcard`]) and read `?` as an ordinary
//! character (a path component named `a?` — a dataset pattern has no such
//! component and refuses it as unmatchable) — an allow that matches more widens write access, which is the
//! direction a deny-list exists to prevent. See [`Pattern::parse_block`].
//!
//! Neither is the implicit default: there is no name a caller reaches for
//! without having chosen. The grammar has no escape for a literal `*`, so a
//! value-holding caller routed through the pattern constructor cannot say
//! "exactly this" — `{"mountpoint": "/**"}` would become an allow over every
//! path on the node. The split is what makes that unwritable rather than
//! merely discouraged.
//!
//! The choice changes metacharacter *interpretation* and nothing else.
//! Subtree inheritance, case folding, allow-vs-block resolution and the
//! fallthrough are properties of the rule, identical either way: a literal
//! allow of `/srv/app` covers `/srv/app/data` exactly as `allow_pattern` of
//! `/srv/app` does.
//!
//! [`block_literal`]: PathGuardBuilder::block_literal
//! [`block_pattern`]: PathGuardBuilder::block_pattern
//!
//! ## Component-wise matching, never string-prefix matching
//!
//! `/tank` must not match `/tankX`. Everything here operates on the component
//! vectors produced by [`crate::fs::path`], so a prefix comparison is not even
//! expressible. Inheritance is realised the same way: an entry's pattern is
//! matched with an implicit trailing `**`, which matches zero or more whole
//! components — never a partial one. A block's in-component glob is matched
//! against a single component after the split, so no wildcard ever crosses a
//! `/`: `/srv/*.env` covers `/srv/a.env` and its subtree, never
//! `/srv/x/a.env`.
//!
//! ## Per-operation denial semantics
//!
//! [`Operation::Enumerate`] hides a denied entry and counts it; every other
//! operation errors. See [`Operation::denial_effect`].
//!
//! ## Case folding
//!
//! [`ALWAYS_BLOCKED`] and configured **block** entries match
//! ASCII-case-insensitively, so `/TANK/Docker/System/abc` cannot slip past
//! them; for a block, matching more is the safe direction. Configured
//! **allow** entries match case-*sensitively*: Linux paths and ZFS dataset
//! names are case-sensitive, so folding an allow entry would admit a
//! genuinely different object, and for an allow, matching less is the safe
//! direction.

use std::borrow::Cow;
use std::fmt;
use std::sync::OnceLock;

use crate::files::redact::RedactSpec;
use crate::fs::error::FsError;
use crate::fs::path::{DatasetName, NormPath, PathError};

/// Maximum number of segments in a single pattern. Matching is O(segments ×
/// components) via the table in [`matches_components`], so this is a
/// readability bound rather than a safety one.
const MAX_PATTERN_SEGMENTS: usize = 64;

// ---------------------------------------------------------------------------
// Namespace
// ---------------------------------------------------------------------------

/// The two independent namespaces the guard evaluates.
///
/// A rule tagged with one namespace never matches a target in the other; there
/// is no implicit conversion between a mountpoint path and the dataset mounted
/// there, because working that out requires reading the node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Namespace {
    /// Absolute filesystem paths (`/tank/services/media`).
    Path,
    /// ZFS dataset / btrfs subvolume names (`tank/services/media`).
    Dataset,
}

impl Namespace {
    /// Why a literal pattern segment could never match a component in this
    /// namespace, or `None` when it could.
    ///
    /// A dataset segment is held to [`DatasetName`]'s character set, because
    /// that set is what every dataset target in the program has already been
    /// through: a segment outside it — `data@nightly`, say — cannot match any
    /// target that exists. A path component carries no such restriction (`/`
    /// is the separator and control characters are already refused by the
    /// parse), so a path literal is always matchable.
    fn literal_rejection(self, segment: &str) -> Option<&'static str> {
        match self {
            Namespace::Path => None,
            Namespace::Dataset => (!crate::fs::path::is_valid_dataset_component(segment))
                .then_some(DATASET_COMPONENT_RULE),
        }
    }

    /// [`literal_rejection`](Self::literal_rejection) for a block glob
    /// segment: its non-wildcard characters are held to the same set, and a
    /// leading literal `-` is refused, since no dataset component starts with
    /// one. A glob made only of wildcards is always matchable.
    fn glob_rejection(self, segment: &str) -> Option<&'static str> {
        match self {
            Namespace::Path => None,
            Namespace::Dataset => {
                let charset_ok = segment.chars().all(|c| {
                    matches!(c, '*' | '?') || crate::fs::path::is_dataset_component_char(c)
                });
                (!charset_ok || segment.starts_with('-')).then_some(DATASET_COMPONENT_RULE)
            }
        }
    }
}

/// What a dataset component may hold, for [`PatternError::UnmatchableSegment`].
const DATASET_COMPONENT_RULE: &str =
    "dataset components match [A-Za-z0-9_.:-]+, space permitted, no leading '-'";

impl fmt::Display for Namespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Namespace::Path => "path",
            Namespace::Dataset => "dataset",
        })
    }
}

// ---------------------------------------------------------------------------
// Operation
// ---------------------------------------------------------------------------

/// What the caller is about to do to the target.
///
/// The guard needs this for two reasons: the fallthrough when nothing matches
/// differs between reads and mutations (see the module docs), and the
/// *consequence* of a denial differs per operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operation {
    /// List what is there. A denied entry is skipped and counted.
    Enumerate,
    /// Read a named object's properties/usage.
    Read,
    /// Take a snapshot.
    Snapshot,
    /// Change the object (create, set a property, mount, rename).
    Mutate,
    /// Destroy the object or one of its snapshots.
    Destroy,
}

/// What a denial does to the caller, per [`Operation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DenialEffect {
    /// Drop the entry from the result and increment a hidden counter.
    Skip,
    /// Fail the call.
    Error,
}

impl Operation {
    /// Whether this operation changes the node.
    ///
    /// This is the one place the operation class enters the decision: a
    /// mutating operation on a target no entry matches is refused, a read is
    /// permitted. See the module docs for why.
    pub fn is_mutating(self) -> bool {
        match self {
            Operation::Enumerate | Operation::Read => false,
            Operation::Snapshot | Operation::Mutate | Operation::Destroy => true,
        }
    }

    /// The per-operation denial semantics of §8.
    ///
    /// - `Enumerate` → `Skip`. One denied entry must not fail a whole listing,
    ///   and naming what was hidden leaks the thing the rule hides. The count
    ///   is reported; the identities are not.
    /// - `Read` → `Error`. The caller named a specific object; returning
    ///   nothing silently would be a lie.
    /// - `Snapshot` → `Error`. Note this is deliberately *not* the same as a
    ///   node lacking snapshot capability: conflating them would leave a
    ///   denied dataset un-snapshotted while the caller believes it has a
    ///   rollback point.
    /// - `Mutate` → `Error`.
    /// - `Destroy` → `Error`, and the reason belongs in the preflight's
    ///   blocking reasons so it is visible before the operator approves the
    ///   operation.
    pub fn denial_effect(self) -> DenialEffect {
        match self {
            Operation::Enumerate => DenialEffect::Skip,
            Operation::Read | Operation::Snapshot | Operation::Mutate | Operation::Destroy => {
                DenialEffect::Error
            }
        }
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Operation::Enumerate => "enumerate",
            Operation::Read => "read",
            Operation::Snapshot => "snapshot",
            Operation::Mutate => "mutate",
            Operation::Destroy => "destroy",
        })
    }
}

// ---------------------------------------------------------------------------
// Target
// ---------------------------------------------------------------------------

/// The thing being evaluated, carrying its namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    /// An absolute filesystem path.
    Path(&'a NormPath),
    /// A dataset / subvolume name.
    Dataset(&'a DatasetName),
}

impl Target<'_> {
    /// Which namespace's rules apply.
    pub fn namespace(&self) -> Namespace {
        match self {
            Target::Path(_) => Namespace::Path,
            Target::Dataset(_) => Namespace::Dataset,
        }
    }

    /// The normalised components matching runs against.
    pub fn components(&self) -> &[String] {
        match self {
            Target::Path(p) => p.components(),
            Target::Dataset(d) => d.components(),
        }
    }
}

impl fmt::Display for Target<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Path(p) => write!(f, "{p}"),
            Target::Dataset(d) => write!(f, "{d}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Patterns
// ---------------------------------------------------------------------------

/// One segment of a component-glob pattern.
///
/// Every segment matches whole components; none can match across a `/`,
/// because the pattern is split on `/` before any segment is read. The one
/// segment that looks inside a component, [`Segment::Glob`], is produced only
/// by [`Pattern::parse_block`]: an in-component wildcard in an allow entry
/// would reintroduce prefix matching one level down — `/tank*` admitting
/// `/tankX` — which is the fail-open direction this module exists to close.
/// In a block entry the same over-match only refuses more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    /// Matches exactly one component, compared in full.
    Literal(String),
    /// Matches exactly one component, whatever it contains.
    Star,
    /// Matches zero or more components.
    DoubleStar,
    /// Matches exactly one component against an in-component glob: `*` is
    /// any run of characters (including none, and including a leading `.`),
    /// `?` is exactly one character, everything else is literal. Never
    /// contains `**`. Block entries only.
    Glob(String),
}

impl fmt::Display for Segment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Segment::Literal(s) | Segment::Glob(s) => f.write_str(s),
            Segment::Star => f.write_str("*"),
            Segment::DoubleStar => f.write_str("**"),
        }
    }
}

/// Why a pattern was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PatternError {
    /// A pattern with no segments at all.
    #[error("invalid dataset pattern {pattern:?}: must have at least one segment")]
    Empty { pattern: String },

    /// A path entry that named the filesystem root (`/`, `//`, `/.`).
    ///
    /// Every entry covers its whole subtree, so a root entry is not "the root
    /// directory" — it is *every path on the node*. As an allow that is a
    /// blanket lift of default-deny, which is the fail-open direction and is
    /// almost never what an operator meant to write; it is also what a caller
    /// deriving a scope by walking up a path used to land on.
    ///
    /// The remedy this names is *narrowing*, never widening. It deliberately
    /// does not suggest `/**`: the caller most likely to hit this is one
    /// holding a literal value — a mountpoint out of `deploy.json`, say — for
    /// which `/**` is not a legible statement of intent but a total lift of
    /// default-deny wearing one. A rule that really is meant to cover the
    /// whole node is written as a pattern entry, by a caller that chose
    /// pattern semantics on purpose.
    #[error(
        "invalid path entry {pattern:?}: names the filesystem root, and every entry covers \
         its whole subtree — so this would match every path on the node. Name the subtree you \
         mean (`/tank`) instead"
    )]
    Root { pattern: String },

    /// A **literal** entry whose value is not a well-formed path or dataset
    /// name in its namespace.
    ///
    /// A literal entry is split and validated by [`NormPath`] /
    /// [`DatasetName`] rather than by the pattern grammar, so it inherits
    /// their rejections wholesale — `..`, control characters, a relative path,
    /// an absolute dataset name, an over-long input, an out-of-charset dataset
    /// component. The inner [`PathError`] says which.
    #[error("invalid {namespace} entry {value:?}: {source}")]
    InvalidLiteral {
        namespace: Namespace,
        value: String,
        source: PathError,
    },

    /// A literal segment no target in this namespace could ever contain, such
    /// as a dataset segment holding `@` — or a block glob whose literal
    /// characters no target could contain, such as `*@x`.
    ///
    /// Such an entry matches nothing, and a rule that matches nothing is a
    /// *dropped* rule: a dead allow fails closed and is noticed the first time
    /// an operation is refused, but a dead block fails open and is noticed by
    /// nobody. Both are refused at parse time for the same reason a malformed
    /// pattern is.
    #[error(
        "invalid {namespace} pattern {pattern:?}: segment {segment:?} can never match a \
         {namespace} component ({expected})"
    )]
    UnmatchableSegment {
        namespace: Namespace,
        pattern: String,
        segment: String,
        expected: &'static str,
    },

    /// A path pattern that did not start with `/`.
    #[error("invalid path pattern {pattern:?}: must be absolute (start with '/')")]
    Relative { pattern: String },

    /// A dataset pattern that started with `/`.
    #[error("invalid dataset pattern {pattern:?}: must not start with '/'")]
    Absolute { pattern: String },

    /// A `..` segment. Meaningless in a pattern and rejected for the same
    /// reason targets reject it.
    #[error("invalid {namespace} pattern {pattern:?}: must not contain '..' segments")]
    ParentDir {
        namespace: Namespace,
        pattern: String,
    },

    /// A `**` inside a segment that is not exactly `**` (`**x`, `a**b`).
    ///
    /// `**` matches zero or more *whole* components, so it has no meaning
    /// inside one. Refused in every entry kind.
    #[error(
        "invalid {namespace} pattern {pattern:?}: segment {segment:?} uses '**' inside a \
         component; '**' is valid only as a whole segment"
    )]
    MixedWildcard {
        namespace: Namespace,
        pattern: String,
        segment: String,
    },

    /// A `*` mixed with literal text (`*.env`, `tank*`) in an entry that is
    /// not a block.
    ///
    /// Only a block may match inside a component: an allow that matches more
    /// widens what may be mutated, which is the fail-open direction, and a
    /// redaction is held to the allow grammar. The entry is refused rather
    /// than reinterpreted.
    #[error(
        "invalid {namespace} pattern {pattern:?}: segment {segment:?} mixes '*' with literal \
         text; in-component wildcards are accepted only in block entries (block_paths, \
         block_datasets), while allow and redact entries match whole components only"
    )]
    InComponentWildcard {
        namespace: Namespace,
        pattern: String,
        segment: String,
    },

    /// NUL or a control character.
    #[error("invalid {namespace} pattern {pattern:?}: must not contain NUL or control characters")]
    ControlChar {
        namespace: Namespace,
        pattern: String,
    },

    /// More than [`MAX_PATTERN_SEGMENTS`] segments.
    #[error("invalid {namespace} pattern {pattern:?}: too many segments (max {max})")]
    TooManySegments {
        namespace: Namespace,
        pattern: String,
        max: usize,
    },
}

/// A sequence of [`Segment`]s bound to the namespace it applies to.
///
/// There are two ways to build one, and they differ in exactly one respect —
/// whether `*`, `**`, `?` and `[` in the input are *syntax* or *data*:
///
/// - [`Pattern::parse`] reads the input as the component-glob grammar, so
///   `/srv/*` covers every child of `/srv`. [`Pattern::parse_block`] reads
///   the same grammar plus in-component `*` and `?`, for block entries only.
/// - [`Pattern::literal`] splits the input with [`NormPath`] / [`DatasetName`]
///   and makes every component a [`Segment::Literal`], so `/srv/*` covers the
///   single directory actually named `*` and nothing else.
///
/// Subtree inheritance is a property of the *rule*, not of the constructor:
/// [`CompiledRule`] appends the implicit trailing `**` either way, so a
/// literal entry for `/srv/app` covers `/srv/app/data` exactly as a pattern
/// entry does. Only metacharacter interpretation changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    namespace: Namespace,
    segments: Vec<Segment>,
}

/// Which grammar [`Pattern::parse_with`] reads: the whole-component one every
/// entry may use, or that plus in-component `*`/`?` for block entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Grammar {
    Strict,
    Block,
}

impl Pattern {
    /// Parse a pattern in `namespace`, reading `*` and `**` as wildcards.
    ///
    /// Use [`Pattern::literal`] instead whenever the input is a value rather
    /// than an expression — a mountpoint, a dataset name, a subvolume path
    /// out of a config file. This grammar has no escape for a literal `*`, so
    /// a value that happens to contain one silently becomes a wildcard, and
    /// for an allow entry that is the fail-open direction.
    ///
    /// Path patterns are absolute (`/tank/**`); dataset patterns are not
    /// (`tank/**`). Empty and `.` segments are collapsed exactly as
    /// [`crate::fs::path::normalize`] collapses them, so a pattern and a
    /// target are segmented by the same rules. `..` is rejected.
    ///
    /// This is the grammar for allow and redact entries: wildcards match
    /// whole components only. A `*` mixed with literal text is refused as
    /// [`PatternError::InComponentWildcard`], and `?` is an ordinary
    /// character.
    pub fn parse(namespace: Namespace, pattern: &str) -> Result<Self, PatternError> {
        Self::parse_with(namespace, pattern, Grammar::Strict)
    }

    /// Parse a **block** pattern: the [`Pattern::parse`] grammar plus
    /// in-component wildcards, so `/**/*.env` blocks every `.env`-suffixed
    /// file at any depth.
    ///
    /// A segment containing `*` or `?` other than a bare `*` becomes a
    /// [`Segment::Glob`]: `*` matches any run of characters within the
    /// component — including none and including a leading `.`, so `*.env`
    /// covers `.env` itself — and `?` matches exactly one character. There is
    /// no escape for a literal `*` or `?`. A glob still matches one whole
    /// component and can never cross a `/`; `**` remains valid only as a
    /// whole segment ([`PatternError::MixedWildcard`] otherwise).
    ///
    /// Blocks alone get this because over-matching is their safe direction:
    /// a block that catches a file nobody meant only refuses more, where an
    /// allow that did would widen write access.
    ///
    /// A dataset glob's literal characters are held to the dataset charset,
    /// and it may not open with a literal `-`, for the reason
    /// [`PatternError::UnmatchableSegment`] gives: a glob no dataset could
    /// match is a dead block.
    pub fn parse_block(namespace: Namespace, pattern: &str) -> Result<Self, PatternError> {
        Self::parse_with(namespace, pattern, Grammar::Block)
    }

    fn parse_with(
        namespace: Namespace,
        pattern: &str,
        grammar: Grammar,
    ) -> Result<Self, PatternError> {
        if pattern.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(PatternError::ControlChar {
                namespace,
                pattern: pattern.to_string(),
            });
        }
        match namespace {
            Namespace::Path => {
                if !pattern.starts_with('/') {
                    return Err(PatternError::Relative {
                        pattern: pattern.to_string(),
                    });
                }
            }
            Namespace::Dataset => {
                if pattern.starts_with('/') {
                    return Err(PatternError::Absolute {
                        pattern: pattern.to_string(),
                    });
                }
            }
        }

        let mut segments = Vec::new();
        for raw in pattern.split('/') {
            match raw {
                "" | "." => continue,
                ".." => {
                    return Err(PatternError::ParentDir {
                        namespace,
                        pattern: pattern.to_string(),
                    });
                }
                "**" => segments.push(Segment::DoubleStar),
                "*" => segments.push(Segment::Star),
                other if other.contains("**") => {
                    return Err(PatternError::MixedWildcard {
                        namespace,
                        pattern: pattern.to_string(),
                        segment: other.to_string(),
                    });
                }
                other if grammar == Grammar::Block && other.contains(['*', '?']) => {
                    if let Some(expected) = namespace.glob_rejection(other) {
                        return Err(PatternError::UnmatchableSegment {
                            namespace,
                            pattern: pattern.to_string(),
                            segment: other.to_string(),
                            expected,
                        });
                    }
                    segments.push(Segment::Glob(other.to_string()));
                }
                other if other.contains('*') => {
                    return Err(PatternError::InComponentWildcard {
                        namespace,
                        pattern: pattern.to_string(),
                        segment: other.to_string(),
                    });
                }
                other => {
                    // A literal no component in this namespace could ever
                    // hold makes the whole entry dead; refuse it here rather
                    // than let a dead block look like a live one.
                    if let Some(expected) = namespace.literal_rejection(other) {
                        return Err(PatternError::UnmatchableSegment {
                            namespace,
                            pattern: pattern.to_string(),
                            segment: other.to_string(),
                            expected,
                        });
                    }
                    segments.push(Segment::Literal(other.to_string()));
                }
            }
        }

        if segments.len() > MAX_PATTERN_SEGMENTS {
            return Err(PatternError::TooManySegments {
                namespace,
                pattern: pattern.to_string(),
                max: MAX_PATTERN_SEGMENTS,
            });
        }
        // A zero-segment dataset pattern names nothing; a zero-segment path
        // pattern names the root, and with the implicit trailing `**` that is
        // every path on the node. Neither is a rule anyone means to write.
        if segments.is_empty() {
            return Err(match namespace {
                Namespace::Dataset => PatternError::Empty {
                    pattern: pattern.to_string(),
                },
                Namespace::Path => PatternError::Root {
                    pattern: pattern.to_string(),
                },
            });
        }

        Ok(Self {
            namespace,
            segments,
        })
    }

    /// Build a pattern from `value` taken **literally**: every component
    /// becomes a [`Segment::Literal`], so `*`, `**`, `?` and `[` are ordinary
    /// characters that match only themselves.
    ///
    /// This is the constructor for a caller holding a *value* — a mountpoint,
    /// a dataset name, a subvolume path read from configuration. Such a caller
    /// has no way to escape a metacharacter in the glob grammar, so routing it
    /// through [`Pattern::parse`] turns `{"mountpoint": "/**"}` into a
    /// fleet-wide allow. Here it is a rule about the directory named `**`.
    ///
    /// The value is split and validated by [`NormPath`] (paths) or
    /// [`DatasetName`] (datasets) — the same parsers every *target* goes
    /// through — so `..`, control characters, a relative path, an absolute
    /// dataset name, an out-of-charset dataset component and an over-long
    /// input are all still refused, as [`PatternError::InvalidLiteral`]. Empty
    /// and `.` components collapse exactly as they do in [`Pattern::parse`].
    ///
    /// `/` is refused, for the reason [`PatternError::Root`] gives: with the
    /// implicit trailing `**` every entry carries, it is every path on the
    /// node.
    ///
    /// Note that a dataset value may not contain `*` at all — it is outside
    /// the ZFS name charset, so no dataset that exists could bear it and the
    /// entry would be a dead rule. That is refused here rather than accepted
    /// as a block matching nothing.
    pub fn literal(namespace: Namespace, value: &str) -> Result<Self, PatternError> {
        let invalid = |e: PathError| PatternError::InvalidLiteral {
            namespace,
            value: value.to_string(),
            source: e,
        };
        let components = match namespace {
            Namespace::Path => NormPath::parse(value)
                .map_err(invalid)?
                .components()
                .to_vec(),
            Namespace::Dataset => DatasetName::parse(value)
                .map_err(invalid)?
                .components()
                .to_vec(),
        };

        if components.len() > MAX_PATTERN_SEGMENTS {
            return Err(PatternError::TooManySegments {
                namespace,
                pattern: value.to_string(),
                max: MAX_PATTERN_SEGMENTS,
            });
        }
        // Only a path can normalise to nothing; `DatasetName::parse` already
        // refuses an empty name. A zero-component path is the root, and with
        // the implicit trailing `**` that is every path on the node.
        if components.is_empty() {
            return Err(PatternError::Root {
                pattern: value.to_string(),
            });
        }

        Ok(Self {
            namespace,
            segments: components.into_iter().map(Segment::Literal).collect(),
        })
    }

    /// The namespace this pattern applies to.
    pub fn namespace(&self) -> Namespace {
        self.namespace
    }

    /// The parsed segments.
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// How specific this pattern is.
    ///
    /// Counted as the number of segments that must match a component of their
    /// own: `**` matches zero or more and therefore pins nothing, so it
    /// contributes nothing. `fast/docker/data` scores 3, `fast/docker/**`
    /// scores 2, `**` scores 0. A [`Segment::Glob`] pins one component and
    /// counts 1, like `*`.
    ///
    /// This does **not** decide allow-vs-block: any block covering a target
    /// denies it. [`PathGuard::evaluate`] uses it only to pick which of
    /// several covering blocks names itself in the denial message.
    pub fn specificity(&self) -> usize {
        self.segments
            .iter()
            .filter(|s| !matches!(s, Segment::DoubleStar))
            .count()
    }

    /// This pattern extended to cover its whole subtree: the object it names
    /// **and every descendant**, at any depth.
    ///
    /// That is exactly one trailing `**`, which matches zero or more whole
    /// components — so inheritance stays component-wise and `/tank` still does
    /// not reach `/tankX`. Appending to a pattern that already ends in `**` is
    /// harmless: two adjacent `**` segments denote the same set as one.
    pub fn subtree(mut self) -> Self {
        self.segments.push(Segment::DoubleStar);
        self
    }

    /// Whether this pattern matches `target`, using `fold` for literal
    /// segments. Always `false` across namespaces.
    pub fn matches(&self, target: Target<'_>, fold: CaseFold) -> bool {
        self.namespace == target.namespace()
            && matches_components(&self.segments, target.components(), fold)
    }
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let body = self
            .segments
            .iter()
            .map(Segment::to_string)
            .collect::<Vec<_>>()
            .join("/");
        match self.namespace {
            Namespace::Path => write!(f, "/{body}"),
            Namespace::Dataset => f.write_str(&body),
        }
    }
}

/// How literal segments compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CaseFold {
    /// Byte-for-byte. Used for allow entries, where matching *less* is safe.
    Sensitive,
    /// ASCII-case-insensitive. Used for block entries, where matching *more*
    /// is safe.
    Insensitive,
}

impl CaseFold {
    fn eq(self, component: &str, literal: &str) -> bool {
        match self {
            CaseFold::Sensitive => component == literal,
            CaseFold::Insensitive => component.eq_ignore_ascii_case(literal),
        }
    }

    /// The character comparison [`Segment::Glob`] literals use; it agrees with
    /// [`eq`](Self::eq) on every character.
    fn char_eq(self, a: char, b: char) -> bool {
        match self {
            CaseFold::Sensitive => a == b,
            CaseFold::Insensitive => a.eq_ignore_ascii_case(&b),
        }
    }
}

/// Component-wise glob match.
///
/// `dp[i][j]` is "`segments[i..]` matches `components[j..]`", filled from the
/// end, so a pattern with several `**` segments costs O(segments × components)
/// rather than backtracking exponentially.
fn matches_components(segments: &[Segment], components: &[String], fold: CaseFold) -> bool {
    let (ns, nc) = (segments.len(), components.len());
    // One extra row/column for the "both exhausted" base case.
    let mut dp = vec![vec![false; nc + 1]; ns + 1];
    dp[ns][nc] = true;

    for i in (0..ns).rev() {
        for j in (0..=nc).rev() {
            dp[i][j] = match &segments[i] {
                Segment::DoubleStar => {
                    // Consume zero components, or one more and stay put.
                    dp[i + 1][j] || (j < nc && dp[i][j + 1])
                }
                Segment::Star => j < nc && dp[i + 1][j + 1],
                Segment::Literal(lit) => j < nc && fold.eq(&components[j], lit) && dp[i + 1][j + 1],
                Segment::Glob(glob) => {
                    j < nc && dp[i + 1][j + 1] && glob_match(glob, &components[j], fold)
                }
            };
        }
    }

    dp[0][0]
}

/// Whether one component matches an in-component glob ([`Segment::Glob`]):
/// `*` is any run of characters, including none; `?` is exactly one
/// character; anything else compares under `fold`.
///
/// Operates on `char`s, so `?` consumes one character of a multibyte name
/// rather than one byte of it. The single-backtrack-point scan is the classic
/// one: on a mismatch it resumes just after the most recent `*`, which is
/// sufficient because a later `*` can absorb anything an earlier one could.
/// Worst case O(glob × component), never exponential.
fn glob_match(glob: &str, component: &str, fold: CaseFold) -> bool {
    let g: Vec<char> = glob.chars().collect();
    let c: Vec<char> = component.chars().collect();
    let (mut gi, mut ci) = (0, 0);
    // (glob index just past the last `*`, component index that `*` stopped at)
    let mut resume: Option<(usize, usize)> = None;

    while ci < c.len() {
        match g.get(gi) {
            Some('*') => {
                resume = Some((gi + 1, ci));
                gi += 1;
            }
            Some(&p) if p == '?' || fold.char_eq(c[ci], p) => {
                gi += 1;
                ci += 1;
            }
            _ => match resume {
                // Let the last `*` absorb one more character and retry.
                Some((after_star, absorbed)) => {
                    resume = Some((after_star, absorbed + 1));
                    gi = after_star;
                    ci = absorbed + 1;
                }
                None => return false,
            },
        }
    }
    g[gi..].iter().all(|&p| p == '*')
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// Which way a rule points.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleKind {
    /// Admits the subtree it names.
    Allow,
    /// Refuses the subtree it names, whatever allow entries also cover it.
    Block,
}

impl fmt::Display for RuleKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RuleKind::Allow => "allow",
            RuleKind::Block => "block",
        })
    }
}

/// One compiled-in block that no configuration can lift.
#[derive(Debug, Clone, Copy)]
pub struct HardBlock {
    /// Which namespace it is written in.
    pub namespace: Namespace,
    /// The component-glob pattern; it covers its whole subtree.
    pub pattern: &'static str,
    /// Why it exists — surfaced in the denial.
    pub reason: &'static str,
}

/// The blocks that ship compiled in, applying to **every** operation under
/// **every** configuration.
///
/// This table is deliberately tiny. Keeping objects out of reach is the
/// allow-list's job — a compiled-in rule cannot know one homelab's layout from
/// another's, and a table that tried would be policy masquerading as safety.
/// An entry earns its place here only when a *broad* allow entry an operator
/// would reasonably write, such as `fast/**`, would otherwise sweep in
/// something that is not theirs to manage.
///
/// Entries ship in namespace pairs wherever both namespaces can express the
/// same object, so a denial never requires resolving a path to a dataset —
/// which would mean reading the node from inside a pure module.
pub const ALWAYS_BLOCKED: &[HardBlock] = &[
    // -- dockerd's own datasets -------------------------------------------
    //
    // `<pool>/docker/system/<hash>` is dockerd's ZFS storage driver's own
    // dataset; its numeric snapshots are live clone origins for the image
    // layers of running containers. Destroying one breaks the image store.
    //
    // The leading `**` makes this depth-independent: dockerd's data root is
    // configurable, so `docker/system` can sit at any depth under a pool, and
    // an allow entry written above it must not reach it wherever it lands.
    HardBlock {
        namespace: Namespace::Dataset,
        pattern: "**/docker/system/**",
        reason: "dockerd-owned dataset: its snapshots are live clone origins for running \
                 containers' image layers",
    },
    HardBlock {
        namespace: Namespace::Path,
        pattern: "/**/docker/system/**",
        reason: "dockerd-owned dataset: its snapshots are live clone origins for running \
                 containers' image layers",
    },
    // -- Docker secrets ----------------------------------------------------
    //
    // `/run/secrets/<name>` is where a Docker secret is bind-mounted. §7:
    // secret paths are never readable, by any tool, on any path — so unlike
    // everything else here, this one exists for the *read* side.
    HardBlock {
        namespace: Namespace::Path,
        pattern: "/run/secrets/**",
        reason: "Docker secret mount point: secret paths are never readable",
    },
];

static COMPILED_HARD_BLOCKS: OnceLock<Vec<CompiledRule>> = OnceLock::new();

/// [`ALWAYS_BLOCKED`], compiled once.
///
/// A malformed entry is a programming error and panics on first use;
/// `hard_block_patterns_all_parse` catches it in CI before that can happen.
fn hard_blocks() -> &'static [CompiledRule] {
    COMPILED_HARD_BLOCKS.get_or_init(|| {
        ALWAYS_BLOCKED
            .iter()
            .map(|rule| {
                let pattern = Pattern::parse(rule.namespace, rule.pattern).unwrap_or_else(|e| {
                    panic!(
                        "ALWAYS_BLOCKED pattern {:?} is malformed: {e}",
                        rule.pattern
                    )
                });
                CompiledRule::new(
                    RuleKind::Block,
                    pattern,
                    CaseFold::Insensitive,
                    Cow::Borrowed(rule.pattern),
                    Cow::Borrowed(rule.reason),
                )
            })
            .collect()
    })
}

// ---------------------------------------------------------------------------
// Decisions
// ---------------------------------------------------------------------------

/// Which layer produced a denial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DenySource {
    /// The compiled-in [`ALWAYS_BLOCKED`] table.
    Hardcoded,
    /// A configured block entry covering the target.
    Block,
    /// The default-deny fallthrough: a mutating operation on a target no
    /// configured entry matched.
    NotAllowed,
}

impl fmt::Display for DenySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DenySource::Hardcoded => "hardcoded block",
            DenySource::Block => "block entry",
            DenySource::NotAllowed => "default deny",
        })
    }
}

/// A denial and why it happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyReason {
    /// Which precedence layer denied.
    pub source: DenySource,
    /// The pattern that matched, if a rule matched at all. `None` for
    /// [`DenySource::NotAllowed`], where the denial is the absence of a match.
    pub pattern: Option<String>,
    /// Human-readable justification.
    pub reason: String,
    /// The target, rendered.
    pub target: String,
    /// The operation that was refused.
    pub operation: Operation,
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} of {:?} refused by {}",
            self.operation, self.target, self.source
        )?;
        if let Some(pattern) = &self.pattern {
            write!(f, " rule {pattern:?}")?;
        }
        write!(f, ": {}", self.reason)
    }
}

impl From<DenyReason> for FsError {
    fn from(reason: DenyReason) -> Self {
        FsError::Denied(reason.to_string())
    }
}

/// The raw guard decision, before per-operation denial semantics are applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Permitted.
    Allow,
    /// Refused, with the reason.
    Deny(DenyReason),
}

impl Decision {
    /// Whether the decision permits the operation.
    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allow)
    }
}

/// A decision with [`Operation::denial_effect`] already applied.
///
/// Having one type carry both halves is deliberate: a caller cannot reach a
/// denial without also being handed what to do about it, so "error on a denied
/// destroy" and "hide a denied listing entry" cannot be got the wrong way
/// round at a call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Go ahead.
    Allowed,
    /// Denied under [`Operation::Enumerate`]: drop the entry, count it, say
    /// nothing about which entry it was.
    Skipped(DenyReason),
    /// Denied under any other operation: fail the call.
    Refused(DenyReason),
}

impl Outcome {
    /// `Ok(true)` permitted, `Ok(false)` denied-but-skippable, `Err` refused.
    pub fn into_result(self) -> Result<bool, FsError> {
        match self {
            Outcome::Allowed => Ok(true),
            Outcome::Skipped(_) => Ok(false),
            Outcome::Refused(reason) => Err(reason.into()),
        }
    }

    /// Whether the operation may proceed.
    pub fn is_allowed(&self) -> bool {
        matches!(self, Outcome::Allowed)
    }
}

// ---------------------------------------------------------------------------
// PathGuard
// ---------------------------------------------------------------------------

/// A compiled rule: the subtree it covers, which way it points, and how
/// specific it is.
#[derive(Debug, Clone)]
struct CompiledRule {
    kind: RuleKind,
    /// The pattern with its implicit trailing `**` already applied, so
    /// matching it *is* the inheritance check.
    subtree: Pattern,
    /// Specificity of the pattern **as written**, before the trailing `**`.
    specificity: usize,
    fold: CaseFold,
    /// The pattern as written, for the denial message.
    source: Cow<'static, str>,
    reason: Cow<'static, str>,
}

impl CompiledRule {
    fn new(
        kind: RuleKind,
        pattern: Pattern,
        fold: CaseFold,
        source: Cow<'static, str>,
        reason: Cow<'static, str>,
    ) -> Self {
        let specificity = pattern.specificity();
        Self {
            kind,
            subtree: pattern.subtree(),
            specificity,
            fold,
            source,
            reason,
        }
    }

    /// Whether `target` is the object this rule names, or a descendant of it.
    fn covers(&self, target: Target<'_>) -> bool {
        self.subtree.matches(target, self.fold)
    }

    fn deny_reason(&self, source: DenySource, target: Target<'_>, op: Operation) -> DenyReason {
        DenyReason {
            source,
            pattern: Some(self.source.to_string()),
            reason: self.reason.to_string(),
            target: target.to_string(),
            operation: op,
        }
    }
}

/// The guard. Cheap to clone, `Send + Sync`, and immutable once built — the
/// only way to obtain one is [`PathGuardBuilder::build`].
///
/// [`PathGuard::new()`] is the *unconfigured* guard: nothing is allow-listed,
/// so every mutating operation is refused and reads are limited only by
/// [`ALWAYS_BLOCKED`]. A real node's guard is built from its inventory entry;
/// see [`crate::inventory::FsRules`].
#[derive(Debug, Clone, Default)]
pub struct PathGuard {
    rules: Vec<CompiledRule>,
    /// `fs_rules.redact` entries in configuration order. Not part of
    /// [`evaluate`](Self::evaluate): redaction changes what a permitted read
    /// returns, never whether it is permitted.
    redactions: Vec<(Pattern, RedactSpec)>,
}

impl PathGuard {
    /// A guard with no configuration: [`ALWAYS_BLOCKED`] and default-deny.
    pub fn new() -> Self {
        Self::default()
    }

    /// The redaction that applies to `path`, first configured match wins.
    pub fn redaction_for(&self, path: &NormPath) -> Option<&RedactSpec> {
        self.redactions
            .iter()
            .find(|(pattern, _)| pattern.matches(Target::Path(path), CaseFold::Insensitive))
            .map(|(_, spec)| spec)
    }

    /// Start building a configured guard.
    pub fn builder() -> PathGuardBuilder {
        PathGuardBuilder::default()
    }

    /// Evaluate `target` for `op`.
    ///
    /// 1. [`ALWAYS_BLOCKED`] is consulted first and returns before any
    ///    configured entry is reachable — that ordering is the mechanism by
    ///    which configuration cannot lift it, and it is asserted by
    ///    `hard_blocks_win_under_any_configuration`.
    /// 2. Otherwise, **any** configured block covering `target` refuses it.
    ///    Specificity does not enter this step; see the module docs.
    /// 3. Otherwise, any configured allow covering `target` permits it.
    /// 4. If nothing covers `target`, a mutating operation is refused and a
    ///    read is permitted (see the module docs).
    pub fn evaluate(&self, target: Target<'_>, op: Operation) -> Decision {
        for rule in hard_blocks() {
            if rule.covers(target) {
                return Decision::Deny(rule.deny_reason(DenySource::Hardcoded, target, op));
            }
        }

        // A block covering the target denies it, whatever else covers it.
        // Specificity is used only to choose which of several covering blocks
        // names itself in the denial — the most specific one is the most
        // informative — so the *decision* stays independent of both insertion
        // order and pattern shape.
        let mut blocked: Option<&CompiledRule> = None;
        let mut allowed = false;
        for rule in &self.rules {
            if !rule.covers(target) {
                continue;
            }
            match rule.kind {
                RuleKind::Block => {
                    if blocked.is_none_or(|best| rule.specificity > best.specificity) {
                        blocked = Some(rule);
                    }
                }
                RuleKind::Allow => allowed = true,
            }
        }

        if let Some(rule) = blocked {
            return Decision::Deny(rule.deny_reason(DenySource::Block, target, op));
        }
        if allowed {
            return Decision::Allow;
        }
        if op.is_mutating() {
            return Decision::Deny(DenyReason {
                source: DenySource::NotAllowed,
                pattern: None,
                reason: format!(
                    "no {} allow entry covers this target; mutating operations are denied by \
                     default",
                    target.namespace()
                ),
                target: target.to_string(),
                operation: op,
            });
        }
        Decision::Allow
    }

    /// [`evaluate`](Self::evaluate) with [`Operation::denial_effect`] applied.
    /// This is the entry point callers should use.
    pub fn apply(&self, target: Target<'_>, op: Operation) -> Outcome {
        match self.evaluate(target, op) {
            Decision::Allow => Outcome::Allowed,
            Decision::Deny(reason) => match op.denial_effect() {
                DenialEffect::Skip => Outcome::Skipped(reason),
                DenialEffect::Error => Outcome::Refused(reason),
            },
        }
    }

    /// `Ok(true)` permitted, `Ok(false)` denied-but-skippable (only reachable
    /// for [`Operation::Enumerate`]), `Err(FsError::Denied)` refused.
    pub fn permits(&self, target: Target<'_>, op: Operation) -> Result<bool, FsError> {
        self.apply(target, op).into_result()
    }

    /// Convenience wrappers for the common single-namespace call sites.
    pub fn permits_path(&self, path: &NormPath, op: Operation) -> Result<bool, FsError> {
        self.permits(Target::Path(path), op)
    }

    /// See [`permits_path`](Self::permits_path).
    pub fn permits_dataset(&self, dataset: &DatasetName, op: Operation) -> Result<bool, FsError> {
        self.permits(Target::Dataset(dataset), op)
    }

    /// Does this guard let the caller see `name`, a dataset or a
    /// `dataset@snapshot` of one? A name that is not a valid dataset name is
    /// not shown.
    ///
    /// For keeping names the guard hides out of a report that would otherwise
    /// echo them (a mount table, a dry-run listing, a clone's name): a hidden
    /// entry is counted, never named.
    pub fn shows_dataset_name(&self, name: &str) -> bool {
        let dataset = name.split_once('@').map_or(name, |(dataset, _)| dataset);
        DatasetName::parse(dataset).is_ok_and(|d| {
            self.apply(Target::Dataset(&d), Operation::Read)
                .is_allowed()
        })
    }

    /// A filter for one enumeration pass, which hides denied entries and
    /// counts them.
    pub fn enumeration(&self) -> EnumerationFilter<'_> {
        EnumerationFilter {
            guard: self,
            hidden: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// EnumerationFilter
// ---------------------------------------------------------------------------

/// Applies [`Operation::Enumerate`] semantics across a listing: denied entries
/// are dropped and counted, and the count — never the identities — is what
/// gets reported. Naming what was hidden would leak exactly the thing the rule
/// hides.
#[derive(Debug)]
pub struct EnumerationFilter<'g> {
    guard: &'g PathGuard,
    hidden: usize,
}

impl EnumerationFilter<'_> {
    /// Whether this entry belongs in the result. Denied entries increment
    /// [`hidden`](Self::hidden).
    pub fn admit(&mut self, target: Target<'_>) -> bool {
        match self.guard.apply(target, Operation::Enumerate) {
            Outcome::Allowed => true,
            Outcome::Skipped(_) | Outcome::Refused(_) => {
                self.hidden += 1;
                false
            }
        }
    }

    /// How many entries were hidden.
    pub fn hidden(&self) -> usize {
        self.hidden
    }
}

// ---------------------------------------------------------------------------
// PathGuardBuilder
// ---------------------------------------------------------------------------

/// Builds a [`PathGuard`] from configuration.
///
/// Every entry covers its whole subtree, so ordering does not matter:
/// [`PathGuard::evaluate`] answers from the *set* of covering entries — any
/// block denies — never from insertion order, so building the same set of
/// entries in any order yields the same decisions.
///
/// Entries come in two flavours and the caller picks one explicitly:
/// [`allow_literal`](Self::allow_literal) / [`block_literal`](Self::block_literal)
/// for a value, [`allow_pattern`](Self::allow_pattern) /
/// [`block_pattern`](Self::block_pattern) for a component-glob expression. See
/// the module docs for why neither is the default.
///
/// A malformed entry is an `Err`, never a dropped rule. A dropped **allow**
/// fails closed and gets noticed the first time an operation is refused; a
/// dropped **block** fails open and gets noticed by nobody. That asymmetry is
/// why every entry parses or the build fails.
#[derive(Debug, Clone, Default)]
pub struct PathGuardBuilder {
    rules: Vec<CompiledRule>,
    redactions: Vec<(Pattern, RedactSpec)>,
}

impl PathGuardBuilder {
    /// An empty configuration: default-deny for mutations.
    pub fn new() -> Self {
        Self::default()
    }

    /// Admit the object `value` names, taken **literally**, and everything
    /// beneath it.
    ///
    /// This is the entry point for a caller holding a *value* rather than an
    /// expression. `*`, `**`, `?` and `[` in `value` match only themselves;
    /// see [`Pattern::literal`].
    ///
    /// Allow entries match case-*sensitively*: Linux paths and ZFS names are
    /// case-sensitive, so folding here would admit a different object.
    pub fn allow_literal(self, namespace: Namespace, value: &str) -> Result<Self, PatternError> {
        Ok(self.push(
            RuleKind::Allow,
            Pattern::literal(namespace, value)?,
            CaseFold::Sensitive,
            value,
            "covered by an allow entry",
        ))
    }

    /// Refuse the object `value` names, taken **literally**, and everything
    /// beneath it, overriding **every** allow entry that also covers it.
    ///
    /// See [`allow_literal`](Self::allow_literal) for what "literally" buys.
    ///
    /// Block entries fold case, so a case variant of a blocked name cannot
    /// evade them.
    pub fn block_literal(self, namespace: Namespace, value: &str) -> Result<Self, PatternError> {
        Ok(self.push(
            RuleKind::Block,
            Pattern::literal(namespace, value)?,
            CaseFold::Insensitive,
            value,
            "covered by a block entry",
        ))
    }

    /// Admit `pattern` — read as a **component-glob** — and everything
    /// beneath it.
    ///
    /// Only for a caller whose input really is an expression, such as an
    /// operator's `fs_rules:` block. A caller holding a config *value* wants
    /// [`allow_literal`](Self::allow_literal): this grammar has no escape for
    /// a literal `*`, so a value containing one becomes a wildcard, and for an
    /// allow entry that is the fail-open direction.
    ///
    /// Wildcards match whole components only; an in-component `*`
    /// (`/srv/*.env`) is refused as [`PatternError::InComponentWildcard`].
    pub fn allow_pattern(self, namespace: Namespace, pattern: &str) -> Result<Self, PatternError> {
        Ok(self.push(
            RuleKind::Allow,
            Pattern::parse(namespace, pattern)?,
            CaseFold::Sensitive,
            pattern,
            "covered by an allow entry",
        ))
    }

    /// Refuse `pattern` — read as a **component-glob** — and everything
    /// beneath it, overriding **every** allow entry that also covers it,
    /// including a deeper one.
    ///
    /// See [`allow_pattern`](Self::allow_pattern) for when this is the right
    /// constructor. Unlike an allow, a block also accepts in-component `*`
    /// and `?` (`/**/*.env`); see [`Pattern::parse_block`].
    ///
    /// Block entries fold case, so a case variant of a blocked name cannot
    /// evade them.
    pub fn block_pattern(self, namespace: Namespace, pattern: &str) -> Result<Self, PatternError> {
        Ok(self.push(
            RuleKind::Block,
            Pattern::parse_block(namespace, pattern)?,
            CaseFold::Insensitive,
            pattern,
            "covered by a block entry",
        ))
    }

    /// Alias for [`allow_pattern`](Self::allow_pattern), retained only so the
    /// call sites that predate the literal/pattern split keep building.
    ///
    /// Hidden from the docs on purpose: the whole point of the split is that
    /// there is no name a caller reaches for without having chosen between the
    /// two meanings.
    #[doc(hidden)]
    pub fn allow(self, namespace: Namespace, pattern: &str) -> Result<Self, PatternError> {
        self.allow_pattern(namespace, pattern)
    }

    /// Alias for [`block_pattern`](Self::block_pattern). See
    /// [`allow`](Self::allow).
    #[doc(hidden)]
    pub fn block(self, namespace: Namespace, pattern: &str) -> Result<Self, PatternError> {
        self.block_pattern(namespace, pattern)
    }

    /// [`allow_pattern`](Self::allow_pattern) for a sequence of patterns.
    pub fn allow_all<I, S>(
        mut self,
        namespace: Namespace,
        patterns: I,
    ) -> Result<Self, PatternError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for pattern in patterns {
            self = self.allow_pattern(namespace, pattern.as_ref())?;
        }
        Ok(self)
    }

    /// [`block_pattern`](Self::block_pattern) for a sequence of patterns.
    pub fn block_all<I, S>(
        mut self,
        namespace: Namespace,
        patterns: I,
    ) -> Result<Self, PatternError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for pattern in patterns {
            self = self.block_pattern(namespace, pattern.as_ref())?;
        }
        Ok(self)
    }

    /// Serve the files `pattern` names with secrets masked per `spec`.
    ///
    /// `pattern` is a path component-glob matched against the file **exactly**
    /// — unlike a block it does not extend to a subtree, so redacting
    /// `/a/config.yml` does not touch `/a/config.yml/x`; a directory of files
    /// is written with `**`. Matching folds ASCII case: over-matching only
    /// masks more. The grammar is the allow grammar ([`Pattern::parse`]):
    /// wildcards match whole components only.
    pub fn redact(mut self, pattern: &str, spec: RedactSpec) -> Result<Self, PatternError> {
        self.redactions
            .push((Pattern::parse(Namespace::Path, pattern)?, spec));
        Ok(self)
    }

    /// Record one compiled rule. `source` is the entry **as the caller wrote
    /// it**, which is what the denial message quotes back.
    fn push(
        mut self,
        kind: RuleKind,
        pattern: Pattern,
        fold: CaseFold,
        source: &str,
        reason: &'static str,
    ) -> Self {
        self.rules.push(CompiledRule::new(
            kind,
            pattern,
            fold,
            Cow::Owned(source.to_string()),
            Cow::Borrowed(reason),
        ));
        self
    }

    /// Finish. [`ALWAYS_BLOCKED`] is not stored here —
    /// [`PathGuard::evaluate`] reads it from the `const` table directly, so
    /// there is no copy for a later mutation to reach.
    pub fn build(self) -> PathGuard {
        PathGuard {
            rules: self.rules,
            redactions: self.redactions,
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const MUTATING: [Operation; 3] = [Operation::Snapshot, Operation::Mutate, Operation::Destroy];
    const READING: [Operation; 2] = [Operation::Enumerate, Operation::Read];
    const ALL_OPS: [Operation; 5] = [
        Operation::Enumerate,
        Operation::Read,
        Operation::Snapshot,
        Operation::Mutate,
        Operation::Destroy,
    ];

    fn path(s: &str) -> NormPath {
        NormPath::parse(s).unwrap_or_else(|e| panic!("{s:?}: {e}"))
    }

    fn dataset(s: &str) -> DatasetName {
        DatasetName::parse(s).unwrap_or_else(|e| panic!("{s:?}: {e}"))
    }

    fn denied_path(guard: &PathGuard, s: &str, op: Operation) -> bool {
        !guard.evaluate(Target::Path(&path(s)), op).is_allowed()
    }

    fn denied_dataset(guard: &PathGuard, s: &str, op: Operation) -> bool {
        !guard
            .evaluate(Target::Dataset(&dataset(s)), op)
            .is_allowed()
    }

    // -----------------------------------------------------------------------
    // Redaction
    // -----------------------------------------------------------------------

    fn spec(reference: Option<&str>) -> RedactSpec {
        RedactSpec {
            mask_keys: vec![],
            mask_paths: vec![],
            unmask_keys: vec![],
            unmask_paths: vec![],
            inline_secrets: crate::inventory::InlineSecrets::Allow,
            reference: reference.map(str::to_string),
        }
    }

    #[test]
    fn redaction_for_matches_exact_file_and_globs() {
        let guard = PathGuard::builder()
            .redact("/store/a/config.yml", spec(Some("exact {name}")))
            .unwrap()
            .redact("/store/b/**", spec(Some("glob {name}")))
            .unwrap()
            .build();
        let hit = |p: &str| {
            guard
                .redaction_for(&path(p))
                .map(|s| s.reference.clone().unwrap())
        };
        assert_eq!(hit("/store/a/config.yml").as_deref(), Some("exact {name}"));
        assert_eq!(hit("/store/b/x/y.env").as_deref(), Some("glob {name}"));
        assert_eq!(hit("/store/a/other.yml"), None);
        // Exact-file semantics: no implicit subtree.
        assert_eq!(hit("/store/a/config.yml/child"), None);
        assert_eq!(hit("/store/c/config.yml"), None);
    }

    #[test]
    fn redaction_for_first_match_wins_and_clone_keeps_it() {
        let guard = PathGuard::builder()
            .redact("/s/**", spec(Some("first {name}")))
            .unwrap()
            .redact("/s/a", spec(Some("second {name}")))
            .unwrap()
            .build()
            .clone();
        assert_eq!(
            guard
                .redaction_for(&path("/s/a"))
                .unwrap()
                .reference
                .as_deref(),
            Some("first {name}")
        );
        assert!(PathGuard::new().redaction_for(&path("/s/a")).is_none());
    }

    // -----------------------------------------------------------------------
    // Pattern parsing
    // -----------------------------------------------------------------------

    #[test]
    fn pattern_parses_segments() {
        let p = Pattern::parse(Namespace::Path, "/tank/*/x/**").unwrap();
        assert_eq!(
            p.segments(),
            [
                Segment::Literal("tank".into()),
                Segment::Star,
                Segment::Literal("x".into()),
                Segment::DoubleStar,
            ]
        );
        assert_eq!(p.to_string(), "/tank/*/x/**");
    }

    #[test]
    fn pattern_collapses_empty_and_dot_segments() {
        let a = Pattern::parse(Namespace::Path, "/tank//data/").unwrap();
        let b = Pattern::parse(Namespace::Path, "/tank/./data").unwrap();
        let c = Pattern::parse(Namespace::Path, "/tank/data").unwrap();
        assert_eq!(a, c);
        assert_eq!(b, c);
    }

    /// The root path pattern is refused: with the implicit trailing `**`
    /// every entry carries, it would name every path on the node.
    #[test]
    fn pattern_rejects_the_root_path_pattern() {
        for raw in ["/", "//", "/.", "/./"] {
            let err = Pattern::parse(Namespace::Path, raw).unwrap_err();
            assert!(
                matches!(err, PatternError::Root { .. }),
                "{raw:?} gave {err:?}"
            );
            let rendered = err.to_string();
            assert!(rendered.contains("every path on the node"), "{rendered}");
            // The remedy must be to *narrow*. Suggesting `/**` here is how the
            // fleet-wide-allow bypass gets written in the first place: the
            // caller most likely to hit this is one holding a literal
            // mountpoint, for which `/**` is a total lift of default-deny.
            assert!(!rendered.contains("/**"), "{rendered}");
            assert!(rendered.contains("/tank"), "{rendered}");
        }
    }

    /// A rule that really does mean the whole node still has a spelling, so
    /// the rejection above narrows nothing an operator can state on purpose.
    #[test]
    fn a_fleet_wide_path_rule_is_written_as_double_star() {
        let p = Pattern::parse(Namespace::Path, "/**").unwrap();
        assert!(p.matches(Target::Path(&path("/")), CaseFold::Sensitive));
        assert!(p.matches(Target::Path(&path("/a/b/c")), CaseFold::Sensitive));
    }

    /// A rule derived by walking up a path can no longer become a universal
    /// allow: neither step permits it. `NormPath::parent` stops before the
    /// root, and the root pattern the old behaviour produced is refused.
    #[test]
    fn a_root_derived_pattern_cannot_become_a_universal_allow() {
        // The derivation a caller performs: "the scope this object's siblings
        // live in". At depth 1 there is no such scope.
        let shallow = path("/data");
        assert_eq!(shallow.parent(), None, "a depth-1 path has no parent");

        // And even if a caller reached the root some other way, the pattern
        // it would build is not accepted.
        let root = path("/");
        assert!(
            PathGuard::builder()
                .allow(Namespace::Path, &root.to_string())
                .is_err(),
            "a root-derived allow must not compile"
        );

        // So the fallback a caller is left with — the object itself — scopes
        // to that object's subtree and nothing wider.
        let guard = PathGuard::builder()
            .allow(Namespace::Path, &shallow.to_string())
            .unwrap()
            .build();
        assert!(!denied_path(&guard, "/data", Operation::Destroy));
        assert!(!denied_path(&guard, "/data/deep/er", Operation::Destroy));
        assert!(denied_path(&guard, "/etc", Operation::Destroy));
        assert!(denied_path(&guard, "/dataX", Operation::Destroy));
        assert!(denied_path(&guard, "/", Operation::Destroy));
    }

    /// A literal segment outside the dataset character set can never match a
    /// `DatasetName`, so it would be a rule that refuses nothing. It is an
    /// error at parse time instead.
    #[test]
    fn pattern_rejects_a_dataset_literal_that_can_never_match() {
        for raw in ["tank/data@nightly", "tank/-flag", "tank/a/b?c"] {
            let Err(err) = Pattern::parse(Namespace::Dataset, raw) else {
                panic!("{raw:?} must not parse");
            };
            assert!(
                matches!(err, PatternError::UnmatchableSegment { .. }),
                "{raw:?} gave {err:?}"
            );
        }
        // The one this exists for, spelled out.
        let err = Pattern::parse(Namespace::Dataset, "tank/data@nightly").unwrap_err();
        assert!(err.to_string().contains("can never match"), "{err}");
        assert!(
            PathGuard::builder()
                .block(Namespace::Dataset, "tank/data@nightly")
                .is_err(),
            "a dead block must not compile"
        );
    }

    /// The check is per namespace: a path component may hold anything a
    /// dataset component may not, so the same literal is legal there.
    #[test]
    fn pattern_accepts_a_path_literal_outside_the_dataset_charset() {
        for raw in ["/srv/data@nightly", "/srv/a b", "/srv/-flag", "/srv/na?ve"] {
            Pattern::parse(Namespace::Path, raw)
                .unwrap_or_else(|e| panic!("{raw:?} must parse in the path namespace: {e}"));
        }
        // ...and it matches the component it names.
        let p = Pattern::parse(Namespace::Path, "/srv/data@nightly").unwrap();
        assert!(p.matches(
            Target::Path(&path("/srv/data@nightly")),
            CaseFold::Sensitive
        ));
    }

    /// Characters ZFS itself accepts stay usable in a dataset pattern.
    #[test]
    fn pattern_accepts_the_full_dataset_charset() {
        for raw in ["tank/a b", "tank/a:b", "tank/a.b", "tank/a-b", "tank/a_b"] {
            Pattern::parse(Namespace::Dataset, raw)
                .unwrap_or_else(|e| panic!("{raw:?} must parse: {e}"));
        }
    }

    #[test]
    fn pattern_rejects_relative_path_pattern() {
        assert!(matches!(
            Pattern::parse(Namespace::Path, "tank/**").unwrap_err(),
            PatternError::Relative { .. }
        ));
    }

    #[test]
    fn pattern_rejects_absolute_dataset_pattern() {
        assert!(matches!(
            Pattern::parse(Namespace::Dataset, "/tank/**").unwrap_err(),
            PatternError::Absolute { .. }
        ));
    }

    #[test]
    fn pattern_rejects_empty_dataset_pattern() {
        assert!(matches!(
            Pattern::parse(Namespace::Dataset, ".").unwrap_err(),
            PatternError::Empty { .. }
        ));
    }

    #[test]
    fn pattern_rejects_parent_dir() {
        assert!(matches!(
            Pattern::parse(Namespace::Path, "/tank/../etc").unwrap_err(),
            PatternError::ParentDir { .. }
        ));
    }

    #[test]
    fn pattern_rejects_partial_wildcards() {
        // In an allow or redact entry, a partial wildcard would reintroduce
        // prefix matching one level down.
        for bad in ["/tank*", "/tank/*-old", "/tank/a*b", "/srv/db?*.env"] {
            assert!(
                matches!(
                    Pattern::parse(Namespace::Path, bad),
                    Err(PatternError::InComponentWildcard { .. })
                ),
                "{bad:?} should be rejected"
            );
        }
        // `**` inside a component means nothing in either grammar.
        for bad in ["/**x", "/a**b", "/tank/***"] {
            for (grammar, parsed) in [
                ("strict", Pattern::parse(Namespace::Path, bad)),
                ("block", Pattern::parse_block(Namespace::Path, bad)),
            ] {
                assert!(
                    matches!(parsed, Err(PatternError::MixedWildcard { .. })),
                    "{bad:?} should be rejected by the {grammar} grammar"
                );
            }
        }
    }

    #[test]
    fn strict_pattern_reads_question_mark_literally() {
        let p = Pattern::parse(Namespace::Path, "/srv/na?ve").unwrap();
        assert_eq!(p.segments()[1], Segment::Literal("na?ve".into()));
    }

    #[test]
    fn block_pattern_accepts_in_component_wildcards() {
        for (raw, glob) in [
            ("/**/*.env", "*.env"),
            ("/**/.env.*", ".env.*"),
            ("/**/*.sqlite*", "*.sqlite*"),
            ("/srv/db?.env", "db?.env"),
        ] {
            let p = Pattern::parse_block(Namespace::Path, raw).unwrap();
            assert_eq!(p.segments().last(), Some(&Segment::Glob(glob.into())));
            assert_eq!(p.to_string(), raw);
        }
        // Whole-component wildcards parse exactly as in the strict grammar.
        assert_eq!(
            Pattern::parse_block(Namespace::Path, "/tank/*/x/**").unwrap(),
            Pattern::parse(Namespace::Path, "/tank/*/x/**").unwrap()
        );
    }

    #[test]
    fn block_dataset_glob_is_held_to_the_dataset_charset() {
        let p = Pattern::parse_block(Namespace::Dataset, "tank/*-old").unwrap();
        assert_eq!(p.segments()[1], Segment::Glob("*-old".into()));
        for bad in ["tank/*@x", "tank/-*", "tank/?/x*%"] {
            assert!(
                matches!(
                    Pattern::parse_block(Namespace::Dataset, bad),
                    Err(PatternError::UnmatchableSegment { .. })
                ),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn block_glob_pattern_still_caps_segments() {
        let long = "/".to_string() + &vec!["*.env"; MAX_PATTERN_SEGMENTS + 1].join("/");
        assert!(matches!(
            Pattern::parse_block(Namespace::Path, &long).unwrap_err(),
            PatternError::TooManySegments { .. }
        ));
    }

    #[test]
    fn glob_match_table() {
        use CaseFold::{Insensitive as I, Sensitive as S};
        let cases: &[(&str, &str, CaseFold, bool)] = &[
            ("*.env", "db.env", S, true),
            ("*.env", ".env", S, true),
            ("*.env", "._.env", S, true),
            ("*.env", "env", S, false),
            ("*.env", "db.envx", S, false),
            ("*.env", "db.env.bak", S, false),
            (".env.*", ".env.web", S, true),
            (".env.*", ".env.", S, true),
            (".env.*", ".env", S, false),
            ("*.sqlite*", "app.sqlite-wal", S, true),
            ("db?.env", "db1.env", S, true),
            ("db?.env", "db.env", S, false),
            ("db?.env", "db12.env", S, false),
            // `?` is one character, not one byte.
            ("caf?", "café", S, true),
            ("caf??", "café", S, false),
            ("*", "x", S, true),
            ("*.ENV", "db.env", I, true),
            ("*.ENV", "db.env", S, false),
        ];
        for &(glob, component, fold, want) in cases {
            assert_eq!(
                glob_match(glob, component, fold),
                want,
                "{glob:?} vs {component:?} ({fold:?})"
            );
        }
    }

    #[test]
    fn glob_match_does_not_backtrack_exponentially() {
        let long = "a".repeat(10_000);
        let start = std::time::Instant::now();
        assert!(!glob_match("a*a*a*a*a*a*a*a*b", &long, CaseFold::Sensitive));
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn a_block_glob_denies_matching_files_in_both_cases() {
        let guard = PathGuard::builder()
            .allow(Namespace::Path, "/srv/app")
            .unwrap()
            .block(Namespace::Path, "/**/*.env")
            .unwrap()
            .build();
        for p in ["/srv/app/foo.env", "/srv/app/FOO.ENV", "/srv/app/.env"] {
            for op in ALL_OPS {
                assert!(denied_path(&guard, p, op), "{p} / {op}");
            }
        }
        for p in ["/srv/app/foo.envrc", "/srv/app/env"] {
            for op in ALL_OPS {
                assert!(!denied_path(&guard, p, op), "{p} / {op}");
            }
        }
    }

    #[test]
    fn a_block_glob_beats_a_deeper_literal_allow() {
        let guard = PathGuard::builder()
            .allow(Namespace::Path, "/srv/app/config/db.env")
            .unwrap()
            .block(Namespace::Path, "/**/*.env")
            .unwrap()
            .build();
        for op in ALL_OPS {
            assert!(
                denied_path(&guard, "/srv/app/config/db.env", op),
                "db.env / {op}"
            );
        }
    }

    #[test]
    fn a_block_glob_covers_its_subtree_without_crossing_a_separator() {
        let guard = PathGuard::builder()
            .allow(Namespace::Path, "/etc")
            .unwrap()
            .block(Namespace::Path, "/**/*.d")
            .unwrap()
            .block(Namespace::Path, "/srv/*.env")
            .unwrap()
            .build();
        assert!(denied_path(&guard, "/etc/conf.d/x", Operation::Mutate));
        assert!(denied_path(&guard, "/etc/conf.d", Operation::Mutate));
        assert!(!denied_path(&guard, "/etc/confd/x", Operation::Mutate));
        // `/srv/*.env` matches one component under `/srv`, never deeper.
        assert!(denied_path(&guard, "/srv/a.env", Operation::Read));
        assert!(!denied_path(&guard, "/srv/x/a.env", Operation::Read));
    }

    #[test]
    fn allow_and_redact_refuse_in_component_wildcards() {
        assert!(matches!(
            PathGuard::builder().allow_pattern(Namespace::Path, "/srv/*.env"),
            Err(PatternError::InComponentWildcard { .. })
        ));
        assert!(matches!(
            PathGuard::builder().allow_pattern(Namespace::Dataset, "tank/*-old"),
            Err(PatternError::InComponentWildcard { .. })
        ));
        assert!(matches!(
            PathGuard::builder().redact("/srv/*.env", spec(None)),
            Err(PatternError::InComponentWildcard { .. })
        ));
        // `?` stays literal in an allow: it admits only the name with a `?`.
        let guard = PathGuard::builder()
            .allow_pattern(Namespace::Path, "/srv/na?ve")
            .unwrap()
            .build();
        assert!(!denied_path(&guard, "/srv/na?ve", Operation::Mutate));
        assert!(denied_path(&guard, "/srv/naive", Operation::Mutate));
    }

    #[test]
    fn pattern_rejects_control_chars() {
        assert!(matches!(
            Pattern::parse(Namespace::Path, "/tank/\n").unwrap_err(),
            PatternError::ControlChar { .. }
        ));
    }

    #[test]
    fn pattern_rejects_too_many_segments() {
        let long = "/".to_string() + &vec!["a"; MAX_PATTERN_SEGMENTS + 1].join("/");
        assert!(matches!(
            Pattern::parse(Namespace::Path, &long).unwrap_err(),
            PatternError::TooManySegments { .. }
        ));
    }

    #[test]
    fn specificity_ignores_double_stars() {
        let p = |s: &str| Pattern::parse(Namespace::Dataset, s).unwrap().specificity();
        assert_eq!(p("**"), 0);
        assert_eq!(p("fast/**"), 1);
        assert_eq!(p("fast/docker/**"), 2);
        assert_eq!(p("fast/docker/data"), 3);
        assert_eq!(p("fast/*/data"), 3);
        assert_eq!(p("fast/docker/data/hl-ctrl"), 4);
        let b = |s: &str| {
            Pattern::parse_block(Namespace::Dataset, s)
                .unwrap()
                .specificity()
        };
        assert_eq!(b("**/*-old"), 1);
        assert_eq!(b("fast/*-old/data"), 3);
    }

    #[test]
    fn subtree_appends_one_double_star() {
        let p = Pattern::parse(Namespace::Dataset, "fast/docker").unwrap();
        assert_eq!(p.subtree().to_string(), "fast/docker/**");
    }

    // -----------------------------------------------------------------------
    // Literal entries
    //
    // The pattern grammar has no escape for a literal `*`, so a caller holding
    // a *value* — a mountpoint, a dataset name, a subvolume path out of a
    // config file — cannot say "exactly this" through `Pattern::parse`. These
    // tests pin the constructor that lets it.
    // -----------------------------------------------------------------------

    /// The reported bypass, in its narrowest form: a `deploy.json` carrying
    /// `{"mountpoint": "/**"}` must not hand the run authority over the node.
    #[test]
    fn literal_double_star_root_does_not_permit_anything_else() {
        let guard = PathGuard::builder()
            .allow_literal(Namespace::Path, "/**")
            .unwrap()
            .build();

        for op in ALL_OPS {
            // The only thing this entry names is a directory actually called
            // `**`, plus its descendants.
            assert!(!denied_path(&guard, "/**", op), "{op} on /**");
            assert!(!denied_path(&guard, "/**/inner", op), "{op} on /**/inner");
        }
        for op in MUTATING {
            assert!(denied_path(&guard, "/etc", op), "{op} on /etc");
            assert!(
                denied_path(&guard, "/etc/shadow", op),
                "{op} on /etc/shadow"
            );
            assert!(denied_path(&guard, "/", op), "{op} on /");
            assert!(denied_path(&guard, "/srv/app", op), "{op} on /srv/app");
        }
    }

    /// `allow /*` and `allow /testbtrfs/*` were the other two shapes of the
    /// same bypass: a single `*` is one whole component under the glob
    /// grammar, so it swept in every sibling.
    #[test]
    fn literal_single_star_does_not_sweep_siblings() {
        let guard = PathGuard::builder()
            .allow_literal(Namespace::Path, "/*")
            .unwrap()
            .allow_literal(Namespace::Path, "/testbtrfs/*")
            .unwrap()
            .build();

        for op in MUTATING {
            assert!(!denied_path(&guard, "/*", op), "{op} on /*");
            assert!(!denied_path(&guard, "/testbtrfs/*", op));
            assert!(denied_path(&guard, "/etc", op), "{op} on /etc");
            assert!(
                denied_path(&guard, "/testbtrfs/someone-else", op),
                "{op} on /testbtrfs/someone-else"
            );
        }
    }

    /// Every metacharacter the grammar knows, plus the ones a future grammar
    /// might: all data, none of them syntax.
    #[test]
    fn literal_metacharacters_match_only_themselves() {
        for raw in ["/srv/*", "/srv/**", "/srv/?", "/srv/[a-z]", "/srv/a*b"] {
            let guard = PathGuard::builder()
                .allow_literal(Namespace::Path, raw)
                .unwrap()
                .build();

            assert!(
                !denied_path(&guard, raw, Operation::Mutate),
                "{raw} must cover itself"
            );
            for sibling in ["/srv/app", "/srv/x", "/srv/ab", "/srv/z"] {
                assert!(
                    denied_path(&guard, sibling, Operation::Mutate),
                    "{raw} must not cover {sibling}"
                );
            }
            // And never the parent it sits under.
            assert!(denied_path(&guard, "/srv", Operation::Mutate), "{raw}");
        }
    }

    /// A literal entry that *does* name a real object behaves exactly like the
    /// pattern entry for the same text: inheritance is a property of the rule,
    /// not of the constructor.
    #[test]
    fn literal_entry_inherits_its_whole_subtree() {
        let guard = PathGuard::builder()
            .allow_literal(Namespace::Path, "/srv/app")
            .unwrap()
            .allow_literal(Namespace::Dataset, "fast/docker/data")
            .unwrap()
            .build();

        for op in ALL_OPS {
            assert!(!denied_path(&guard, "/srv/app", op));
            assert!(!denied_path(&guard, "/srv/app/data", op));
            assert!(!denied_path(&guard, "/srv/app/data/db/wal", op));
            assert!(!denied_dataset(&guard, "fast/docker/data", op));
            assert!(!denied_dataset(
                &guard,
                "fast/docker/data/hl-ctrl/db/wal",
                op
            ));
        }
        // Component-wise, still: `/srv/appX` is not under `/srv/app`.
        for op in MUTATING {
            assert!(denied_path(&guard, "/srv/appX", op));
            assert!(denied_dataset(&guard, "fast/docker/dataX", op));
        }
    }

    /// A literal block covers its subtree and overrides a broader allow, the
    /// same way a pattern block does.
    #[test]
    fn literal_block_overrides_allow_and_covers_its_subtree() {
        let guard = PathGuard::builder()
            .allow_pattern(Namespace::Path, "/srv/**")
            .unwrap()
            .block_literal(Namespace::Path, "/srv/*")
            .unwrap()
            .build();

        for op in MUTATING {
            assert!(denied_path(&guard, "/srv/*", op));
            assert!(denied_path(&guard, "/srv/*/inner", op));
            // The block names one directory, so the rest of the allow stands.
            assert!(!denied_path(&guard, "/srv/app", op));
        }
    }

    /// Block entries fold ASCII case whichever constructor built them.
    #[test]
    fn literal_block_folds_case_and_literal_allow_does_not() {
        let guard = PathGuard::builder()
            .allow_pattern(Namespace::Path, "/srv/**")
            .unwrap()
            .block_literal(Namespace::Path, "/srv/Secret*")
            .unwrap()
            .build();
        assert!(denied_path(&guard, "/srv/secret*", Operation::Mutate));
        assert!(denied_path(&guard, "/srv/SECRET*", Operation::Mutate));

        let allowing = PathGuard::builder()
            .allow_literal(Namespace::Path, "/srv/App*")
            .unwrap()
            .build();
        assert!(!denied_path(&allowing, "/srv/App*", Operation::Mutate));
        assert!(denied_path(&allowing, "/srv/app*", Operation::Mutate));
    }

    /// A literal entry is split by `NormPath` / `DatasetName`, so it inherits
    /// every rejection a *target* gets. Nothing is repaired.
    #[test]
    fn literal_entry_rejects_what_the_target_parsers_reject() {
        let bad_paths = [
            "/srv/../etc",  // `..` is refused, never resolved
            "/srv/\0/x",    // NUL
            "/srv/\u{7}/x", // control character
            "srv/app",      // not absolute
            "",             // empty
        ];
        for raw in bad_paths {
            let err = PathGuard::builder()
                .allow_literal(Namespace::Path, raw)
                .unwrap_err();
            assert!(
                matches!(err, PatternError::InvalidLiteral { .. }),
                "{raw:?} gave {err:?}"
            );
        }

        let bad_datasets = [
            "tank/../data",      // `..`
            "/tank/data",        // absolute
            "tank/data@nightly", // `@` is outside the ZFS charset
            "tank/-flag",        // leading `-` reads as a flag
            "tank/*",            // `*` is outside the charset: a dead rule
            "tank/**",
            "",
        ];
        for raw in bad_datasets {
            let err = PathGuard::builder()
                .block_literal(Namespace::Dataset, raw)
                .unwrap_err();
            assert!(
                matches!(err, PatternError::InvalidLiteral { .. }),
                "{raw:?} gave {err:?}"
            );
        }
    }

    /// The root is not a rule target however the entry was written.
    #[test]
    fn literal_entry_rejects_the_root_path() {
        for raw in ["/", "//", "/.", "/./"] {
            let err = PathGuard::builder()
                .allow_literal(Namespace::Path, raw)
                .unwrap_err();
            assert!(
                matches!(err, PatternError::Root { .. }),
                "{raw:?} gave {err:?}"
            );
        }
    }

    /// Empty and `.` components collapse identically on both constructors, so
    /// a literal entry and a target are segmented by the same rules.
    #[test]
    fn literal_entry_collapses_empty_and_dot_components() {
        let a = Pattern::literal(Namespace::Path, "/srv//app/").unwrap();
        let b = Pattern::literal(Namespace::Path, "/srv/./app").unwrap();
        let c = Pattern::literal(Namespace::Path, "/srv/app").unwrap();
        assert_eq!(a, c);
        assert_eq!(b, c);
    }

    /// Where the two constructors *do* differ is visible in the segments: the
    /// same text is syntax to one and data to the other.
    #[test]
    fn literal_and_pattern_constructors_disagree_on_metacharacters() {
        let parsed = Pattern::parse(Namespace::Path, "/srv/*/x/**").unwrap();
        let literal = Pattern::literal(Namespace::Path, "/srv/*/x/**").unwrap();
        assert_eq!(
            parsed.segments(),
            [
                Segment::Literal("srv".into()),
                Segment::Star,
                Segment::Literal("x".into()),
                Segment::DoubleStar,
            ]
        );
        assert_eq!(
            literal.segments(),
            [
                Segment::Literal("srv".into()),
                Segment::Literal("*".into()),
                Segment::Literal("x".into()),
                Segment::Literal("**".into()),
            ]
        );
        assert_ne!(parsed, literal);
        // Specificity counts segments that pin a component of their own; only
        // `**` pins nothing. The literal pins all four.
        assert_eq!(parsed.specificity(), 3);
        assert_eq!(literal.specificity(), 4);
    }

    /// A denial quotes the entry as the caller wrote it, literal or not.
    #[test]
    fn literal_entry_names_itself_in_a_denial() {
        let guard = PathGuard::builder()
            .allow_pattern(Namespace::Path, "/srv/**")
            .unwrap()
            .block_literal(Namespace::Path, "/srv/*")
            .unwrap()
            .build();
        let Decision::Deny(reason) =
            guard.evaluate(Target::Path(&path("/srv/*")), Operation::Destroy)
        else {
            panic!("expected a denial");
        };
        assert_eq!(reason.pattern.as_deref(), Some("/srv/*"));
    }

    // -----------------------------------------------------------------------
    // Component-wise matching — the /tank vs /tankX vs /tank/x triple
    // -----------------------------------------------------------------------

    #[test]
    fn literal_matches_whole_component_only() {
        let p = Pattern::parse(Namespace::Path, "/tank").unwrap();
        assert!(p.matches(Target::Path(&path("/tank")), CaseFold::Sensitive));
        // The failure this whole module exists to prevent.
        assert!(!p.matches(Target::Path(&path("/tankX")), CaseFold::Sensitive));
        assert!(!p.matches(Target::Path(&path("/tank/x")), CaseFold::Sensitive));
        assert!(!p.matches(Target::Path(&path("/Xtank")), CaseFold::Sensitive));
    }

    #[test]
    fn double_star_covers_the_subtree_and_the_node_itself() {
        let p = Pattern::parse(Namespace::Path, "/tank/**").unwrap();
        assert!(p.matches(Target::Path(&path("/tank")), CaseFold::Sensitive));
        assert!(p.matches(Target::Path(&path("/tank/x")), CaseFold::Sensitive));
        assert!(p.matches(Target::Path(&path("/tank/x/y/z")), CaseFold::Sensitive));
        assert!(!p.matches(Target::Path(&path("/tankX")), CaseFold::Sensitive));
        assert!(!p.matches(Target::Path(&path("/tankX/y")), CaseFold::Sensitive));
    }

    #[test]
    fn star_matches_exactly_one_component() {
        let p = Pattern::parse(Namespace::Path, "/tank/*").unwrap();
        assert!(!p.matches(Target::Path(&path("/tank")), CaseFold::Sensitive));
        assert!(p.matches(Target::Path(&path("/tank/x")), CaseFold::Sensitive));
        assert!(!p.matches(Target::Path(&path("/tank/x/y")), CaseFold::Sensitive));
    }

    #[test]
    fn patterns_never_match_across_namespaces() {
        let p = Pattern::parse(Namespace::Path, "/tank/**").unwrap();
        let d = Pattern::parse(Namespace::Dataset, "tank/**").unwrap();
        assert!(!p.matches(Target::Dataset(&dataset("tank/x")), CaseFold::Sensitive));
        assert!(!d.matches(Target::Path(&path("/tank/x")), CaseFold::Sensitive));
    }

    #[test]
    fn case_fold_controls_literal_comparison() {
        let p = Pattern::parse(Namespace::Path, "/tank").unwrap();
        assert!(!p.matches(Target::Path(&path("/TANK")), CaseFold::Sensitive));
        assert!(p.matches(Target::Path(&path("/TANK")), CaseFold::Insensitive));
    }

    #[test]
    fn several_double_stars_in_one_pattern() {
        let p = Pattern::parse(Namespace::Dataset, "**/docker/system/**").unwrap();
        assert!(p.matches(
            Target::Dataset(&dataset("a/b/c/docker/system/h/x/y")),
            CaseFold::Sensitive
        ));
        assert!(p.matches(
            Target::Dataset(&dataset("a/b/c/docker/system")),
            CaseFold::Sensitive
        ));
        assert!(!p.matches(
            Target::Dataset(&dataset("a/b/c/docker/systems")),
            CaseFold::Sensitive
        ));
    }

    // -----------------------------------------------------------------------
    // The hardcoded block table
    // -----------------------------------------------------------------------

    #[test]
    fn hard_block_patterns_all_parse() {
        // `hard_blocks()` panics on a malformed entry; force it here so CI
        // catches a bad table edit rather than a production call site.
        assert_eq!(hard_blocks().len(), ALWAYS_BLOCKED.len());
    }

    #[test]
    fn hard_blocks_deny_dockerd_datasets_for_every_operation() {
        let guard = PathGuard::new();
        for op in ALL_OPS {
            assert!(
                denied_dataset(&guard, "tank/docker/system/0a1b2c", op),
                "{op}"
            );
            assert!(
                denied_dataset(&guard, "tank/docker/system/0a1b2c/deeper", op),
                "{op}"
            );
            // The `docker/system` node itself, and a nested docker root.
            assert!(denied_dataset(&guard, "tank/docker/system", op), "{op}");
            assert!(
                denied_dataset(&guard, "tank/a/b/docker/system/0a1b", op),
                "{op}"
            );
            // Paired path rule — no namespace conversion needed.
            assert!(
                denied_path(&guard, "/tank/docker/system/0a1b2c", op),
                "{op}"
            );
        }
    }

    #[test]
    fn hard_blocks_fold_case() {
        let guard = PathGuard::new();
        for name in [
            "tank/Docker/System/0a1b",
            "tank/DOCKER/SYSTEM/0a1b",
            "TANK/dOcKeR/sYsTeM/0a1b",
        ] {
            assert!(denied_dataset(&guard, name, Operation::Read), "{name}");
        }
    }

    #[test]
    fn hard_blocks_survive_normalisation_traps() {
        let guard = PathGuard::new();
        for name in [
            "tank//docker//system//0a1b",
            "tank/./docker/./system/./0a1b",
            "tank/docker/system/0a1b/",
        ] {
            assert!(denied_dataset(&guard, name, Operation::Destroy), "{name}");
        }
    }

    #[test]
    fn hard_blocks_do_not_catch_adjacent_names() {
        // Reads are broad, so an adjacent name is readable under the default
        // guard; the point here is that the *rule* does not reach it.
        let guard = PathGuard::new();
        for name in [
            "tank/services/dockerX/system/h",
            "tank/docker/other/system/h",
            "tank/docker/systems/h",
        ] {
            assert!(
                !denied_dataset(&guard, name, Operation::Read),
                "{name} should be readable"
            );
        }
    }

    #[test]
    fn hard_blocks_deny_the_docker_secret_mount_for_reads() {
        let guard = PathGuard::new();
        for op in ALL_OPS {
            assert!(denied_path(&guard, "/run/secrets/db_password", op), "{op}");
            assert!(denied_path(&guard, "/run/secrets", op), "{op}");
        }
        // Component-wise: `/run/secretsX` is a different directory.
        assert!(!denied_path(&guard, "/run/secretsX/x", Operation::Read));
    }

    // -----------------------------------------------------------------------
    // Default posture: reads broad, mutations closed
    // -----------------------------------------------------------------------

    #[test]
    fn unconfigured_guard_permits_reads_and_refuses_mutations() {
        let guard = PathGuard::new();
        for op in READING {
            assert!(!denied_dataset(&guard, "tank/services/media", op), "{op}");
            assert!(!denied_path(&guard, "/tank/services/media", op), "{op}");
            // Depth is not a criterion in either direction.
            assert!(!denied_dataset(&guard, "tank", op), "{op}");
        }
        for op in MUTATING {
            assert!(denied_dataset(&guard, "tank/services/media", op), "{op}");
            assert!(denied_path(&guard, "/tank/services/media", op), "{op}");
        }
    }

    #[test]
    fn default_deny_names_itself_in_the_reason() {
        let guard = PathGuard::new();
        let Decision::Deny(reason) = guard.evaluate(
            Target::Dataset(&dataset("tank/services/media")),
            Operation::Destroy,
        ) else {
            panic!("should be denied");
        };
        assert_eq!(reason.source, DenySource::NotAllowed);
        assert_eq!(reason.pattern, None);
        assert!(reason.to_string().contains("default deny"), "{reason}");
    }

    // -----------------------------------------------------------------------
    // Allow inheritance
    // -----------------------------------------------------------------------

    #[test]
    fn allow_inherits_to_descendants_at_any_depth() {
        let guard = PathGuard::builder()
            .allow(Namespace::Dataset, "fast/docker/data")
            .unwrap()
            .build();
        for name in [
            "fast/docker/data",
            "fast/docker/data/hl-ctrl",
            "fast/docker/data/hl-ctrl/db",
            "fast/docker/data/a/b/c/d/e/f/g",
        ] {
            for op in ALL_OPS {
                assert!(!denied_dataset(&guard, name, op), "{name} / {op}");
            }
        }
    }

    #[test]
    fn allow_does_not_reach_outside_its_subtree() {
        let guard = PathGuard::builder()
            .allow(Namespace::Dataset, "fast/docker/data")
            .unwrap()
            .build();
        for name in ["fast", "fast/docker", "fast/docker/dataX", "fast/other"] {
            for op in MUTATING {
                assert!(denied_dataset(&guard, name, op), "{name} / {op}");
            }
        }
    }

    #[test]
    fn allow_shallow_entries_are_ordinary() {
        // Depth is not a criterion: a pool root is mutable when it is allowed,
        // and `<pool>/<app>` — the shape every deploy dataset has — needs no
        // special case.
        let guard = PathGuard::builder()
            .allow(Namespace::Dataset, "testpool")
            .unwrap()
            .allow(Namespace::Path, "/**")
            .unwrap()
            .build();
        for op in MUTATING {
            assert!(!denied_dataset(&guard, "testpool", op), "{op}");
            assert!(!denied_dataset(&guard, "testpool/zfs-basic", op), "{op}");
            assert!(!denied_path(&guard, "/", op), "{op}");
            assert!(!denied_path(&guard, "/testpool/zfs-basic", op), "{op}");
        }
    }

    // -----------------------------------------------------------------------
    // Block overrides allow, and most-specific wins
    // -----------------------------------------------------------------------

    #[test]
    fn block_overrides_an_allowing_ancestor() {
        let guard = PathGuard::builder()
            .allow(Namespace::Dataset, "fast/docker/data")
            .unwrap()
            .block(Namespace::Dataset, "fast/docker/data/hl-ctrl")
            .unwrap()
            .build();
        assert!(!denied_dataset(
            &guard,
            "fast/docker/data/other",
            Operation::Destroy
        ));
        for name in [
            "fast/docker/data/hl-ctrl",
            "fast/docker/data/hl-ctrl/db",
            "fast/docker/data/hl-ctrl/db/wal",
        ] {
            for op in ALL_OPS {
                assert!(denied_dataset(&guard, name, op), "{name} / {op}");
            }
        }
    }

    /// A block is not outranked by a deeper allow: an allowed exception
    /// cannot be carved inside a blocked subtree. To reach one object under a
    /// block, the block itself has to be narrowed.
    #[test]
    fn a_deeper_allow_does_not_reopen_a_blocked_subtree() {
        let guard = PathGuard::builder()
            .allow(Namespace::Dataset, "fast/docker/data")
            .unwrap()
            .block(Namespace::Dataset, "fast/docker/data/hl-ctrl")
            .unwrap()
            .allow(Namespace::Dataset, "fast/docker/data/hl-ctrl/scratch")
            .unwrap()
            .build();
        assert!(!denied_dataset(
            &guard,
            "fast/docker/data/other",
            Operation::Destroy
        ));
        for name in [
            "fast/docker/data/hl-ctrl",
            "fast/docker/data/hl-ctrl/db",
            "fast/docker/data/hl-ctrl/scratch",
            "fast/docker/data/hl-ctrl/scratch/deep/er",
        ] {
            for op in ALL_OPS {
                assert!(denied_dataset(&guard, name, op), "{name} / {op}");
            }
        }
    }

    /// A wildcard block pins fewer segments than a literal allow, and must
    /// still win: the depth-independent idiom the hardcoded table uses for
    /// itself works the same way when an operator writes it.
    #[test]
    fn a_wildcard_block_beats_a_deeper_literal_allow() {
        let guard = PathGuard::builder()
            .allow(Namespace::Dataset, "fast/apps")
            .unwrap()
            .block(Namespace::Dataset, "**/secrets")
            .unwrap()
            .build();
        for name in [
            "fast/apps/secrets",
            "fast/apps/secrets/db",
            "fast/apps/a/b/c/secrets",
        ] {
            for op in ALL_OPS {
                assert!(denied_dataset(&guard, name, op), "{name} / {op}");
            }
        }
        assert!(!denied_dataset(
            &guard,
            "fast/apps/public",
            Operation::Destroy
        ));
    }

    /// Block-beats-allow does not depend on where either sits: a block at any
    /// depth beats an allow at any depth, in both directions.
    #[test]
    fn a_block_at_any_depth_beats_an_allow_at_any_depth() {
        // (allow, block, a target both cover)
        let cases: [(&str, &str, &str); 5] = [
            ("fast/apps", "**/secrets", "fast/apps/secrets"),
            ("fast/apps/a/b/c", "fast", "fast/apps/a/b/c/d"),
            ("**", "fast/apps/deep/thing", "fast/apps/deep/thing"),
            ("fast/**", "**", "fast/anything"),
            ("fast/apps/x", "fast/apps/x", "fast/apps/x/y"),
        ];
        for (allow, block, target) in cases {
            let guard = PathGuard::builder()
                .allow(Namespace::Dataset, allow)
                .unwrap()
                .block(Namespace::Dataset, block)
                .unwrap()
                .build();
            for op in ALL_OPS {
                assert!(
                    denied_dataset(&guard, target, op),
                    "allow {allow:?} + block {block:?}: {target} / {op}"
                );
            }
        }
    }

    #[test]
    fn resolution_is_insertion_order_independent() {
        let forwards = PathGuard::builder()
            .allow(Namespace::Dataset, "fast/docker/data")
            .unwrap()
            .block(Namespace::Dataset, "fast/docker/data/hl-ctrl")
            .unwrap()
            .allow(Namespace::Dataset, "fast/docker/data/hl-ctrl/scratch")
            .unwrap()
            .build();
        let backwards = PathGuard::builder()
            .allow(Namespace::Dataset, "fast/docker/data/hl-ctrl/scratch")
            .unwrap()
            .block(Namespace::Dataset, "fast/docker/data/hl-ctrl")
            .unwrap()
            .allow(Namespace::Dataset, "fast/docker/data")
            .unwrap()
            .build();
        for name in [
            "fast/docker/data",
            "fast/docker/data/hl-ctrl",
            "fast/docker/data/hl-ctrl/db",
            "fast/docker/data/hl-ctrl/scratch",
            "fast/other",
        ] {
            for op in ALL_OPS {
                assert_eq!(
                    denied_dataset(&forwards, name, op),
                    denied_dataset(&backwards, name, op),
                    "{name} / {op}"
                );
            }
        }
    }

    /// The same pattern written both ways denies — the degenerate case of
    /// "any block covering the target denies it".
    #[test]
    fn an_allow_and_a_block_on_the_same_pattern_deny() {
        let guard = PathGuard::builder()
            .allow(Namespace::Dataset, "fast/docker")
            .unwrap()
            .block(Namespace::Dataset, "fast/docker")
            .unwrap()
            .build();
        assert!(denied_dataset(&guard, "fast/docker/x", Operation::Read));
    }

    #[test]
    fn a_block_narrows_reads_too() {
        // Reads are broad by default, and the block-list is what narrows them.
        let guard = PathGuard::builder()
            .block(Namespace::Path, "/tank/secret")
            .unwrap()
            .build();
        for op in ALL_OPS {
            assert!(denied_path(&guard, "/tank/secret", op), "{op}");
            assert!(denied_path(&guard, "/tank/secret/keys", op), "{op}");
        }
        assert!(!denied_path(&guard, "/tank/secretX", Operation::Read));
    }

    #[test]
    fn block_entries_fold_case_and_allow_entries_do_not() {
        let guard = PathGuard::builder()
            .allow(Namespace::Dataset, "tank/services")
            .unwrap()
            .block(Namespace::Dataset, "tank/services/db")
            .unwrap()
            .build();
        // The block reaches a case variant...
        assert!(denied_dataset(&guard, "tank/services/DB", Operation::Read));
        // ...while the allow does not, so a case variant of an allowed name is
        // a different object and stays closed for mutations.
        assert!(denied_dataset(
            &guard,
            "TANK/Services/media",
            Operation::Destroy
        ));
        assert!(!denied_dataset(
            &guard,
            "tank/services/media",
            Operation::Destroy
        ));
    }

    // -----------------------------------------------------------------------
    // Namespaces are independent
    // -----------------------------------------------------------------------

    #[test]
    fn namespaces_are_evaluated_independently() {
        let guard = PathGuard::builder()
            .allow(Namespace::Path, "/tank/services")
            .unwrap()
            .build();
        // Paths are allowed...
        assert!(!denied_path(&guard, "/tank/services/x", Operation::Destroy));
        // ...datasets are untouched by a path-namespace entry.
        assert!(denied_dataset(
            &guard,
            "tank/services/x",
            Operation::Destroy
        ));
    }

    #[test]
    fn block_in_one_namespace_leaves_the_other_alone() {
        let guard = PathGuard::builder()
            .block(Namespace::Dataset, "tank/secret")
            .unwrap()
            .build();
        assert!(denied_dataset(&guard, "tank/secret/a", Operation::Read));
        assert!(!denied_path(&guard, "/tank/secret/a", Operation::Read));
    }

    #[test]
    fn a_dataset_namespace_target_is_not_reached_by_the_path_hard_block() {
        let guard = PathGuard::new();
        // `/run/secrets/...` is a hard-blocked path, but a dataset literally
        // named `run/secrets/x` is a different namespace.
        assert!(denied_path(&guard, "/run/secrets/x", Operation::Read));
        assert!(!denied_dataset(&guard, "run/secrets/x", Operation::Read));
    }

    // -----------------------------------------------------------------------
    // Operation denial semantics
    // -----------------------------------------------------------------------

    #[test]
    fn operation_denial_effects() {
        assert_eq!(Operation::Enumerate.denial_effect(), DenialEffect::Skip);
        for op in [
            Operation::Read,
            Operation::Snapshot,
            Operation::Mutate,
            Operation::Destroy,
        ] {
            assert_eq!(op.denial_effect(), DenialEffect::Error, "{op}");
        }
    }

    #[test]
    fn operation_mutating_classification() {
        assert!(!Operation::Enumerate.is_mutating());
        assert!(!Operation::Read.is_mutating());
        assert!(Operation::Snapshot.is_mutating());
        assert!(Operation::Mutate.is_mutating());
        assert!(Operation::Destroy.is_mutating());
    }

    #[test]
    fn enumerate_denial_skips_and_is_not_an_error() {
        let guard = PathGuard::new();
        let d = dataset("tank/docker/system/0a1b");
        let outcome = guard.apply(Target::Dataset(&d), Operation::Enumerate);
        assert!(matches!(outcome, Outcome::Skipped(_)), "{outcome:?}");
        assert!(
            !guard
                .permits(Target::Dataset(&d), Operation::Enumerate)
                .unwrap(),
            "a denied enumerate entry must be skipped, not permitted"
        );
    }

    #[test]
    fn read_denial_errors_rather_than_returning_nothing() {
        let guard = PathGuard::new();
        let d = dataset("tank/docker/system/0a1b");
        let outcome = guard.apply(Target::Dataset(&d), Operation::Read);
        assert!(matches!(outcome, Outcome::Refused(_)), "{outcome:?}");
        let err = guard
            .permits(Target::Dataset(&d), Operation::Read)
            .unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "{err:?}");
    }

    #[test]
    fn snapshot_denial_errors_and_is_distinguishable_from_no_capability() {
        // A guard denial is `FsError::Denied`, never `NotSupported`: a caller
        // must not read "this node has no ZFS" out of "this dataset is off
        // limits" and believe it has a rollback point.
        let guard = PathGuard::new();
        let d = dataset("tank/data");
        let err = guard
            .permits(Target::Dataset(&d), Operation::Snapshot)
            .unwrap_err();
        assert!(matches!(err, FsError::Denied(_)), "{err:?}");
        assert!(!matches!(err, FsError::NotSupported(_)));
    }

    #[test]
    fn mutate_and_destroy_denials_error_with_a_visible_reason() {
        let guard = PathGuard::builder()
            .allow(Namespace::Dataset, "tank/services")
            .unwrap()
            .block(Namespace::Dataset, "tank/services/db")
            .unwrap()
            .build();
        let d = dataset("tank/services/db");
        for op in [Operation::Mutate, Operation::Destroy] {
            let outcome = guard.apply(Target::Dataset(&d), op);
            let Outcome::Refused(reason) = outcome else {
                panic!("{op} should be refused, got {outcome:?}");
            };
            assert_eq!(reason.source, DenySource::Block);
            assert_eq!(reason.operation, op);
            // The blocking reason must be legible in a preflight.
            assert!(reason.to_string().contains("block"), "{reason}");
            assert!(reason.to_string().contains("tank/services/db"), "{reason}");
        }
    }

    #[test]
    fn enumeration_filter_hides_and_counts() {
        let guard = PathGuard::new();
        let names = [
            "tank/services/media",
            "tank/docker/system/0a1b",
            "tank/services/db",
            "tank/docker/system/ff99",
        ];
        let mut filter = guard.enumeration();
        let kept: Vec<&str> = names
            .iter()
            .filter(|n| filter.admit(Target::Dataset(&dataset(n))))
            .copied()
            .collect();
        assert_eq!(kept, ["tank/services/media", "tank/services/db"]);
        assert_eq!(filter.hidden(), 2);
    }

    #[test]
    fn enumeration_filter_starts_at_zero_hidden() {
        let guard = PathGuard::new();
        assert_eq!(guard.enumeration().hidden(), 0);
    }

    // -----------------------------------------------------------------------
    // Configuration cannot lift the hardcoded blocks
    // -----------------------------------------------------------------------

    #[test]
    fn configuration_cannot_lift_a_hard_block() {
        let guard = PathGuard::builder()
            .allow(Namespace::Dataset, "**")
            .unwrap()
            .allow(Namespace::Path, "/**")
            .unwrap()
            // Even an allow written *at* the blocked object.
            .allow(Namespace::Dataset, "tank/docker/system/0a1b")
            .unwrap()
            .allow(Namespace::Path, "/run/secrets/db_password")
            .unwrap()
            .build();
        for op in ALL_OPS {
            assert!(
                denied_dataset(&guard, "tank/docker/system/0a1b", op),
                "{op}"
            );
            assert!(denied_path(&guard, "/run/secrets/db_password", op), "{op}");
        }
        // ...and the broad allow still works everywhere else.
        assert!(!denied_dataset(
            &guard,
            "tank/services/media",
            Operation::Destroy
        ));
    }

    #[test]
    fn builder_rejects_a_malformed_pattern_rather_than_dropping_it() {
        // Fail closed: a typo'd rule must not silently become "no rule".
        assert!(
            PathGuard::builder()
                .block(Namespace::Dataset, "/tank")
                .is_err()
        );
        assert!(
            PathGuard::builder()
                .allow(Namespace::Path, "tank/*")
                .is_err()
        );
        assert!(
            PathGuard::builder()
                .allow_all(Namespace::Path, ["/ok", "bad"])
                .is_err()
        );
        assert!(
            PathGuard::builder()
                .block_all(Namespace::Dataset, ["ok", "/bad"])
                .is_err()
        );
    }

    #[test]
    fn allow_all_and_block_all_match_the_single_forms() {
        let bulk = PathGuard::builder()
            .allow_all(Namespace::Dataset, ["tank/a", "tank/b"])
            .unwrap()
            .block_all(Namespace::Dataset, ["tank/a/x"])
            .unwrap()
            .build();
        let single = PathGuard::builder()
            .allow(Namespace::Dataset, "tank/a")
            .unwrap()
            .allow(Namespace::Dataset, "tank/b")
            .unwrap()
            .block(Namespace::Dataset, "tank/a/x")
            .unwrap()
            .build();
        for name in ["tank/a", "tank/a/x", "tank/b/y", "tank/c"] {
            for op in ALL_OPS {
                assert_eq!(
                    denied_dataset(&bulk, name, op),
                    denied_dataset(&single, name, op),
                    "{name} / {op}"
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // Denial rendering
    // -----------------------------------------------------------------------

    #[test]
    fn deny_reason_converts_to_fs_error_denied() {
        let guard = PathGuard::new();
        let Decision::Deny(reason) = guard.evaluate(
            Target::Path(&path("/run/secrets/db_password")),
            Operation::Read,
        ) else {
            panic!("should be denied");
        };
        let err: FsError = reason.into();
        assert!(err.to_string().starts_with("Denied: "), "{err}");
        assert!(
            err.to_string().contains("/run/secrets/db_password"),
            "{err}"
        );
    }

    #[test]
    fn outcome_into_result_maps_the_three_cases() {
        let guard = PathGuard::new();
        let ok = dataset("tank/services/media");
        let bad = dataset("tank/docker/system/0a1b");
        assert!(
            guard
                .apply(Target::Dataset(&ok), Operation::Read)
                .into_result()
                .unwrap(),
            "Allowed maps to Ok(true)"
        );
        assert!(
            !guard
                .apply(Target::Dataset(&bad), Operation::Enumerate)
                .into_result()
                .unwrap(),
            "Skipped maps to Ok(false)"
        );
        assert!(
            guard
                .apply(Target::Dataset(&bad), Operation::Destroy)
                .into_result()
                .is_err()
        );
    }

    #[test]
    fn permits_helpers_agree_with_permits() {
        let guard = PathGuard::new();
        let p = path("/tank/services/media");
        let d = dataset("tank/services/media");
        assert_eq!(
            guard.permits_path(&p, Operation::Read).unwrap(),
            guard.permits(Target::Path(&p), Operation::Read).unwrap()
        );
        assert_eq!(
            guard.permits_dataset(&d, Operation::Read).unwrap(),
            guard.permits(Target::Dataset(&d), Operation::Read).unwrap()
        );
    }

    #[test]
    fn shows_dataset_name_hides_a_blocked_dataset_and_its_snapshots() {
        let guard = PathGuard::builder()
            .allow(Namespace::Dataset, "tank/*")
            .unwrap()
            .block(Namespace::Dataset, "tank/vault")
            .unwrap()
            .build();
        assert!(guard.shows_dataset_name("tank/app"));
        assert!(guard.shows_dataset_name("tank/app@daily"));
        assert!(!guard.shows_dataset_name("tank/vault"));
        assert!(!guard.shows_dataset_name("tank/vault@daily"));
        // Not a dataset name at all: never shown.
        assert!(!guard.shows_dataset_name(""));
        assert!(!guard.shows_dataset_name("/tank/app"));
    }

    // -----------------------------------------------------------------------
    // Properties
    // -----------------------------------------------------------------------

    mod props {
        use proptest::prelude::*;

        use super::*;

        /// Dataset-name components, biased hard towards the ones the
        /// hardcoded table cares about and towards the traps (`..`, `//`,
        /// mixed case).
        fn component() -> impl Strategy<Value = String> {
            prop_oneof![
                4 => Just("docker".to_string()),
                4 => Just("system".to_string()),
                2 => Just("DOCKER".to_string()),
                2 => Just("System".to_string()),
                2 => Just("dOcKeR".to_string()),
                2 => Just("tank".to_string()),
                1 => Just("dockerX".to_string()),
                1 => Just("systems".to_string()),
                1 => Just("".to_string()),
                1 => Just(".".to_string()),
                1 => Just("..".to_string()),
                3 => "[a-zA-Z0-9._-]{1,6}",
            ]
        }

        fn dataset_string() -> impl Strategy<Value = String> {
            proptest::collection::vec(component(), 0..7).prop_map(|parts| parts.join("/"))
        }

        fn path_string() -> impl Strategy<Value = String> {
            proptest::collection::vec(component(), 0..7)
                .prop_map(|parts| format!("/{}", parts.join("/")))
        }

        fn operation() -> impl Strategy<Value = Operation> {
            prop_oneof![
                Just(Operation::Enumerate),
                Just(Operation::Read),
                Just(Operation::Snapshot),
                Just(Operation::Mutate),
                Just(Operation::Destroy),
            ]
        }

        /// A pattern that parses in `Namespace::Dataset`, for building
        /// arbitrary configurations.
        fn dataset_pattern() -> impl Strategy<Value = String> {
            proptest::collection::vec(
                prop_oneof![
                    Just("*".to_string()),
                    Just("**".to_string()),
                    Just("docker".to_string()),
                    Just("system".to_string()),
                    Just("tank".to_string()),
                    // No `.` in the charset: `.` and `..` are not pattern
                    // segments, and generating them would only exercise
                    // `Pattern::parse`'s rejection, which has its own tests.
                    // No leading `-` either: a dataset component may not start
                    // with one, so such a literal is refused at parse time.
                    "[a-zA-Z0-9_][a-zA-Z0-9_-]{0,4}",
                ],
                1..5,
            )
            .prop_map(|parts| parts.join("/"))
        }

        /// True iff `components` contain `docker` immediately followed by
        /// `system`, compared case-insensitively — the property the hardcoded
        /// dockerd rule must guarantee, for that node and everything under it.
        fn has_dockerd_system(components: &[String]) -> bool {
            components
                .windows(2)
                .any(|w| w[0].eq_ignore_ascii_case("docker") && w[1].eq_ignore_ascii_case("system"))
        }

        /// Build a guard from generated allow/block entries.
        fn build(allows: &[String], blocks: &[String]) -> PathGuard {
            let mut builder = PathGuard::builder();
            for pattern in allows {
                builder = builder
                    .allow(Namespace::Dataset, pattern)
                    .expect("generated allow pattern must parse");
            }
            for pattern in blocks {
                builder = builder
                    .block(Namespace::Dataset, pattern)
                    .expect("generated block pattern must parse");
            }
            builder.build()
        }

        proptest! {
            #![proptest_config(proptest::test_runner::Config {
                cases: 10_000,
                ..Default::default()
            })]

            /// Property 1: the hardcoded block holds under ANY configuration
            /// the builder can express — including an allow written straight
            /// at the blocked object.
            #[test]
            fn hard_blocks_win_under_any_configuration(
                allows in proptest::collection::vec(dataset_pattern(), 0..4),
                blocks in proptest::collection::vec(dataset_pattern(), 0..4),
                op in operation(),
            ) {
                let mut allows = allows;
                allows.push("tank/docker/system/0a1b2c".to_string());
                allows.push("**".to_string());
                let guard = build(&allows, &blocks);

                let d = DatasetName::parse("tank/docker/system/0a1b2c").unwrap();
                prop_assert!(!guard.evaluate(Target::Dataset(&d), op).is_allowed());
            }

            /// Property 1, generalised: no input string whose normalised
            /// components contain adjacent `docker`/`system` is ever allowed —
            /// for any operation, under any configuration, with any casing,
            /// and through any of the normalisation traps.
            #[test]
            fn dockerd_datasets_are_never_allowed(
                input in dataset_string(),
                allows in proptest::collection::vec(dataset_pattern(), 0..3),
                blocks in proptest::collection::vec(dataset_pattern(), 0..3),
                op in operation(),
            ) {
                let guard = build(&allows, &blocks);

                // A rejected name is trivially unreachable; only accepted ones
                // can be allowed by mistake.
                let Ok(name) = DatasetName::parse(&input) else { return Ok(()); };
                if has_dockerd_system(name.components()) {
                    prop_assert!(
                        !guard.evaluate(Target::Dataset(&name), op).is_allowed(),
                        "{} was allowed for {}",
                        name,
                        op
                    );
                }
            }

            /// The paired path rule gives the same guarantee without a
            /// namespace conversion.
            #[test]
            fn dockerd_paths_are_never_allowed(
                input in path_string(),
                op in operation(),
            ) {
                let guard = PathGuard::builder()
                    .allow(Namespace::Path, "/**")
                    .unwrap()
                    .build();
                let Ok(p) = NormPath::parse(&input) else { return Ok(()); };
                if has_dockerd_system(p.components()) {
                    prop_assert!(
                        !guard.evaluate(Target::Path(&p), op).is_allowed(),
                        "{} was allowed for {}",
                        p,
                        op
                    );
                }
            }

            /// Property 2: an allow entry reaches every descendant, at any
            /// depth, for every operation.
            #[test]
            fn allow_inheritance_reaches_arbitrary_depth(
                tail in proptest::collection::vec("[a-z][a-z0-9_-]{0,5}", 0..12),
                op in operation(),
            ) {
                let guard = PathGuard::builder()
                    .allow(Namespace::Dataset, "fast/docker/data")
                    .unwrap()
                    .build();
                let mut name = "fast/docker/data".to_string();
                for part in &tail {
                    name.push('/');
                    name.push_str(part);
                }
                // A generated tail can re-create `docker/system`, which the
                // hardcoded block owns; that case is property 1's, not this
                // one's.
                let Ok(d) = DatasetName::parse(&name) else { return Ok(()); };
                if has_dockerd_system(d.components()) { return Ok(()); }
                prop_assert!(
                    guard.evaluate(Target::Dataset(&d), op).is_allowed(),
                    "{} was denied for {}",
                    d,
                    op
                );
            }

            /// Property 3: a block overrides an allowing ancestor, everywhere
            /// beneath it.
            #[test]
            fn block_overrides_allow_at_any_depth(
                tail in proptest::collection::vec("[a-z][a-z0-9_-]{0,5}", 0..12),
                op in operation(),
            ) {
                let guard = PathGuard::builder()
                    .allow(Namespace::Dataset, "fast/docker/data")
                    .unwrap()
                    .block(Namespace::Dataset, "fast/docker/data/hl-ctrl")
                    .unwrap()
                    .build();
                let mut name = "fast/docker/data/hl-ctrl".to_string();
                for part in &tail {
                    name.push('/');
                    name.push_str(part);
                }
                let Ok(d) = DatasetName::parse(&name) else { return Ok(()); };
                prop_assert!(
                    !guard.evaluate(Target::Dataset(&d), op).is_allowed(),
                    "{} was allowed for {}",
                    d,
                    op
                );
            }

            /// Property 4: **no** configuration permits a target that any
            /// block entry covers. Allow entries are generated freely — at any
            /// depth, any shape, in any number — and none of them can reopen
            /// what a block closed.
            #[test]
            fn no_configuration_permits_a_target_a_block_covers(
                input in dataset_string(),
                allows in proptest::collection::vec(dataset_pattern(), 0..4),
                blocks in proptest::collection::vec(dataset_pattern(), 1..4),
                op in operation(),
            ) {
                let Ok(name) = DatasetName::parse(&input) else { return Ok(()); };

                // Does any block entry cover the target? Ask a guard built
                // from the blocks alone, under a read — where the fallthrough
                // is "allow", so a denial can only have come from a block.
                let blocks_only = build(&[], &blocks);
                if blocks_only
                    .evaluate(Target::Dataset(&name), Operation::Read)
                    .is_allowed()
                {
                    return Ok(());
                }

                let guard = build(&allows, &blocks);
                prop_assert!(
                    !guard.evaluate(Target::Dataset(&name), op).is_allowed(),
                    "{} was allowed for {} under allows {:?} / blocks {:?}",
                    name,
                    op,
                    allows,
                    blocks
                );
            }

            /// Adding an allow entry never turns a denial into a permission
            /// for a target some block covers — the same guarantee stated as
            /// monotonicity, which reaches shapes the case list does not.
            #[test]
            fn an_extra_allow_never_reopens_a_blocked_target(
                input in dataset_string(),
                allows in proptest::collection::vec(dataset_pattern(), 0..3),
                extra in dataset_pattern(),
                blocks in proptest::collection::vec(dataset_pattern(), 1..3),
                op in operation(),
            ) {
                let Ok(name) = DatasetName::parse(&input) else { return Ok(()); };
                let blocks_only = build(&[], &blocks);
                if blocks_only
                    .evaluate(Target::Dataset(&name), Operation::Read)
                    .is_allowed()
                {
                    return Ok(());
                }
                let mut widened = allows.clone();
                widened.push(extra);
                let after = build(&widened, &blocks);
                prop_assert!(
                    !after.evaluate(Target::Dataset(&name), op).is_allowed(),
                    "{} became allowed for {}",
                    name,
                    op
                );
            }

            /// Property 5: matching is component-wise. Appending characters to
            /// the last component of a target is not the same target, so an
            /// entry for `/srv/tank` never covers `/srv/tankX`.
            #[test]
            fn entries_never_match_a_longer_sibling(
                suffix in "[a-zA-Z0-9]{1,4}",
                op in operation(),
            ) {
                let blocking = PathGuard::builder()
                    .block(Namespace::Path, "/srv/tank")
                    .unwrap()
                    .build();
                let allowing = PathGuard::builder()
                    .allow(Namespace::Path, "/srv/tank")
                    .unwrap()
                    .build();
                let named = NormPath::parse("/srv/tank").unwrap();
                let sibling = NormPath::parse(&format!("/srv/tank{suffix}")).unwrap();

                // The block covers the name it was written for, not a longer
                // sibling: the sibling falls through to the default posture
                // instead of inheriting the block.
                prop_assert!(!blocking.evaluate(Target::Path(&named), op).is_allowed());
                prop_assert_eq!(
                    blocking.evaluate(Target::Path(&sibling), op).is_allowed(),
                    !op.is_mutating()
                );

                // The allow, likewise: the sibling falls through to the
                // default, which is deny for a mutation and allow for a read.
                prop_assert!(allowing.evaluate(Target::Path(&named), op).is_allowed());
                prop_assert_eq!(
                    allowing.evaluate(Target::Path(&sibling), op).is_allowed(),
                    !op.is_mutating()
                );
            }

            /// A denial is never silent for anything but `Enumerate`, and
            /// `Enumerate` is never an error.
            #[test]
            fn denial_effect_holds_for_every_outcome(
                input in dataset_string(),
                op in operation(),
            ) {
                let guard = PathGuard::new();
                let Ok(name) = DatasetName::parse(&input) else { return Ok(()); };
                match guard.apply(Target::Dataset(&name), op) {
                    Outcome::Allowed => {}
                    Outcome::Skipped(_) => prop_assert_eq!(op, Operation::Enumerate),
                    Outcome::Refused(_) => prop_assert_ne!(op, Operation::Enumerate),
                }
            }

            /// The read/mutate posture: with no configuration, a target the
            /// hardcoded table does not cover is readable and unmutable.
            #[test]
            fn unconfigured_posture_is_read_broad_mutate_closed(
                input in dataset_string(),
                op in operation(),
            ) {
                let guard = PathGuard::new();
                let Ok(name) = DatasetName::parse(&input) else { return Ok(()); };
                if has_dockerd_system(name.components()) { return Ok(()); }
                prop_assert_eq!(
                    guard.evaluate(Target::Dataset(&name), op).is_allowed(),
                    !op.is_mutating(),
                    "{} / {}",
                    name,
                    op
                );
            }

            /// The literal-entry guarantee, stated as a property: whatever
            /// metacharacters an entry's value contains, the *only* paths a
            /// mutation is permitted on are that path and its descendants.
            ///
            /// This is the general form of the reported bypass. `allow /**`
            /// was one draw of `entry`; the property says no draw can reach
            /// anything the value does not literally name.
            #[test]
            fn literal_allow_permits_only_itself_and_its_descendants(
                entry in metachar_path(),
                probe in metachar_path(),
                op in operation(),
            ) {
                let Ok(entry_path) = NormPath::parse(&entry) else { return Ok(()); };
                // The root is not a rule target, by either constructor.
                if entry_path.depth() == 0 { return Ok(()); }
                let Ok(probe_path) = NormPath::parse(&probe) else { return Ok(()); };

                let guard = PathGuard::builder()
                    .allow_literal(Namespace::Path, &entry)
                    .expect("a well-formed non-root path is always a valid literal entry")
                    .build();

                // Descendant-or-self, compared component-wise on the
                // *normalised* components — no string prefixes.
                let covered = probe_path.components().len() >= entry_path.components().len()
                    && probe_path
                        .components()
                        .iter()
                        .zip(entry_path.components())
                        .all(|(a, b)| a == b);

                let allowed = guard.evaluate(Target::Path(&probe_path), op).is_allowed();
                prop_assert_eq!(
                    allowed,
                    covered || !op.is_mutating(),
                    "allow_literal({:?}) / {} / {}",
                    entry,
                    probe_path,
                    op
                );
            }
        }

        /// Path strings built from components drawn heavily from the
        /// metacharacters the glob grammar would otherwise consume, plus the
        /// normalisation traps (`.`, `..`, empty).
        fn metachar_path() -> impl Strategy<Value = String> {
            let component = prop_oneof![
                4 => Just("*".to_string()),
                4 => Just("**".to_string()),
                2 => Just("?".to_string()),
                2 => Just("[a-z]".to_string()),
                2 => Just("a*b".to_string()),
                2 => Just("srv".to_string()),
                2 => Just("etc".to_string()),
                1 => Just("".to_string()),
                1 => Just(".".to_string()),
                1 => Just("..".to_string()),
                2 => "[a-zA-Z0-9*?._-]{1,5}",
            ];
            proptest::collection::vec(component, 0..5)
                .prop_map(|parts| format!("/{}", parts.join("/")))
        }
    }
}
