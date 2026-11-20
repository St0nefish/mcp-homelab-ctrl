//! The path-guard grammar, matcher and rule evaluation: a **pure** module — no
//! I/O, no async — with exactly one definition in the workspace.
//!
//! The controller's `hlctrl_core::fs::guard::PathGuard` wraps [`RuleSet`] and
//! adds redaction; the node helper's policy (§5 of
//! `docs/decisions/node-privileged-helper.md`) compiles its `fs` table into
//! one [`RuleSet`] per namespace. Both evaluate rules through this code, so a
//! pattern can never mean one thing on the controller and another on a node.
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
//!   it, at any depth*. Allowing `pool1/docker/data` admits
//!   `pool1/docker/data/hl-ctrl/db/wal`.
//! - A **block** entry refuses the object it names and every descendant.
//!   Blocking `pool1/docker/data/hl-ctrl` refuses that subtree even though
//!   `pool1/docker/data` is allowed.
//! - **Any block covering the target denies it**, whatever allow entries also
//!   cover it and whatever shape either was written in. A block is not
//!   outranked by a deeper allow, and a `**` segment does not weaken it:
//!   `block_datasets: ["**/secrets"]` refuses `pool1/apps/secrets` even under
//!   `allow_datasets: ["pool1/apps"]`. This is a safety deny-list, so the rule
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
//!   `pool1/**` is allowing their own data, not dockerd's internals, and this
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
//! - [`Rule::allow_literal`] / [`Rule::block_literal`] take a **value**.
//!   Every component is matched exactly as given, so `*`, `**`, `?` and `[`
//!   are ordinary filename characters. This is what a caller holding a
//!   mountpoint, a dataset name or a subvolume path out of a config file
//!   wants.
//! - [`Rule::allow_pattern`] / [`Rule::block_pattern`] take a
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
//! ## Component-wise matching, never string-prefix matching
//!
//! `/tank` must not match `/tankX`. Everything here operates on the component
//! vectors produced by [`crate::path`], so a prefix comparison is not even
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
//!
//! ## Fallthrough: open or closed
//!
//! [`RuleSet::evaluate`] applies the per-operation fallthrough above.
//! [`RuleSet::evaluate_closed`] refuses whenever nothing matched, whatever the
//! operation: the node helper's path policy is "`allow_paths` minus
//! `block_paths` governs both reads and writes" (§5.3 of the helper spec), so
//! a read of an unlisted path is refused there, not permitted.
//!
//! [`RuleSet::evaluate_read_admin`] is the helper's evaluation of an admin's
//! read inside its policy roots: the fallthrough is open (no allow entry is
//! needed), configured blocks still refuse, and of [`ALWAYS_BLOCKED`] only
//! the entries whose floor rule binds an admin read
//! ([`crate::floor::refuses`]: `/run/secrets`) apply; `docker/system` is
//! lifted. [`RuleSet::evaluate_admin`] is its evaluation of every admin op:
//! a read as above, and a mutation open too (no allow entry is needed) but
//! held to every block, compiled-in or configured.
//! [`RuleSet::evaluate_identity_admin`] is its evaluation of an admin's
//! storage identity lookup (which dataset or subvolume a path is on, its
//! kind and mode; never its content): no configured entry takes part, and of
//! [`ALWAYS_BLOCKED`] only the entries that bind an admin read apply.

use std::borrow::Cow;
use std::fmt;
use std::sync::OnceLock;

use crate::path::{
    DatasetName, NormPath, PathError, is_dataset_component_char, is_valid_dataset_component,
};

/// Maximum number of segments in a single pattern. Matching is O(segments ×
/// components) via the table in [`matches_components`], so this is a
/// readability bound rather than a safety one.
pub const MAX_PATTERN_SEGMENTS: usize = 64;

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
            Namespace::Dataset => {
                (!is_valid_dataset_component(segment)).then_some(DATASET_COMPONENT_RULE)
            }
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
                let charset_ok = segment
                    .chars()
                    .all(|c| matches!(c, '*' | '?') || is_dataset_component_char(c));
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
    pub const fn is_mutating(self) -> bool {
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
    /// almost never what an operator meant to write; it is also where a caller
    /// deriving a scope by walking up a path can land.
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
    /// [`crate::path::normalize`] collapses them, so a pattern and a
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
    /// contributes nothing. `pool1/docker/data` scores 3, `pool1/docker/**`
    /// scores 2, `**` scores 0. A [`Segment::Glob`] pins one component and
    /// counts 1, like `*`.
    ///
    /// This does **not** decide allow-vs-block: any block covering a target
    /// denies it. [`RuleSet::evaluate`] uses it only to pick which of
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
///
/// Public so the controller's tests can pin the table; it is not part of any
/// rule's API.
#[doc(hidden)]
pub fn glob_match(glob: &str, component: &str, fold: CaseFold) -> bool {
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
/// would reasonably write, such as `pool1/**`, would otherwise sweep in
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

static COMPILED_HARD_BLOCKS: OnceLock<Vec<Rule>> = OnceLock::new();

/// [`ALWAYS_BLOCKED`], compiled once.
///
/// A malformed entry is a programming error and panics on first use;
/// `hard_block_patterns_all_parse` catches it in CI before that can happen.
pub fn hard_blocks() -> &'static [Rule] {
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
                Rule::new(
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

impl DenyReason {
    /// The wire `rule` id of a path-policy denial: the floor entry a
    /// compiled-in pattern belongs to, `block_paths` for a configured block,
    /// `allow_paths` for the closed fallthrough. The helper's `denied` and
    /// the controller's carry the same id for the same denial.
    pub fn path_rule_id(&self) -> &'static str {
        match (self.source, self.pattern.as_deref()) {
            (DenySource::Hardcoded, Some(pattern)) => {
                crate::floor::FloorRule::for_hard_block(pattern).id()
            }
            (DenySource::Hardcoded, None) => "hard_block",
            (DenySource::Block, _) => "block_paths",
            (DenySource::NotAllowed, _) => "allow_paths",
        }
    }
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
// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

/// A compiled rule: the subtree it covers, which way it points, and how
/// specific it is.
///
/// Built by the four constructors below, which fix the grammar and the case
/// fold per [`RuleKind`]: an allow entry matches whole components,
/// case-sensitively; a block entry also takes in-component wildcards and folds
/// case. See the module docs for why neither choice is configurable.
#[derive(Debug, Clone)]
pub struct Rule {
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

impl Rule {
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

    /// Admit the object `value` names, taken **literally**, and everything
    /// beneath it. `*`, `**`, `?` and `[` in `value` match only themselves;
    /// see [`Pattern::literal`]. Matches case-sensitively.
    pub fn allow_literal(namespace: Namespace, value: &str) -> Result<Self, PatternError> {
        Ok(Self::new(
            RuleKind::Allow,
            Pattern::literal(namespace, value)?,
            CaseFold::Sensitive,
            Cow::Owned(value.to_string()),
            Cow::Borrowed("covered by an allow entry"),
        ))
    }

    /// Refuse the object `value` names, taken **literally**, and everything
    /// beneath it, overriding every allow entry that also covers it. Folds
    /// case.
    pub fn block_literal(namespace: Namespace, value: &str) -> Result<Self, PatternError> {
        Ok(Self::new(
            RuleKind::Block,
            Pattern::literal(namespace, value)?,
            CaseFold::Insensitive,
            Cow::Owned(value.to_string()),
            Cow::Borrowed("covered by a block entry"),
        ))
    }

    /// Admit `pattern` — read as a **component-glob** ([`Pattern::parse`]) —
    /// and everything beneath it. Matches case-sensitively.
    pub fn allow_pattern(namespace: Namespace, pattern: &str) -> Result<Self, PatternError> {
        Ok(Self::new(
            RuleKind::Allow,
            Pattern::parse(namespace, pattern)?,
            CaseFold::Sensitive,
            Cow::Owned(pattern.to_string()),
            Cow::Borrowed("covered by an allow entry"),
        ))
    }

    /// Refuse `pattern` — read as a **block** component-glob
    /// ([`Pattern::parse_block`]) — and everything beneath it, overriding
    /// every allow entry that also covers it. Folds case.
    pub fn block_pattern(namespace: Namespace, pattern: &str) -> Result<Self, PatternError> {
        Ok(Self::new(
            RuleKind::Block,
            Pattern::parse_block(namespace, pattern)?,
            CaseFold::Insensitive,
            Cow::Owned(pattern.to_string()),
            Cow::Borrowed("covered by a block entry"),
        ))
    }

    /// Which way this rule points.
    pub fn kind(&self) -> RuleKind {
        self.kind
    }

    /// The namespace this rule is written in.
    pub fn namespace(&self) -> Namespace {
        self.subtree.namespace()
    }

    /// The entry as the caller wrote it.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Whether `target` is the object this rule names, or a descendant of it.
    pub fn covers(&self, target: Target<'_>) -> bool {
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

/// An ordered set of configured [`Rule`]s with the evaluation of
/// `docs/operation-safety-architecture.md` §8.
///
/// Every rule covers its whole subtree, so insertion order never changes a
/// decision: [`evaluate`](Self::evaluate) answers from the *set* of covering
/// rules — any block denies — so building the same rules in any order yields
/// the same decisions. [`ALWAYS_BLOCKED`] is not stored here; evaluation reads
/// it from the `const` table directly, so there is no copy for a later
/// mutation to reach.
#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    rules: Vec<Rule>,
}

impl RuleSet {
    /// No configured rules: [`ALWAYS_BLOCKED`] and the fallthrough only.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one rule.
    pub fn push(&mut self, rule: Rule) {
        self.rules.push(rule);
    }

    /// The configured rules, in insertion order.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Evaluate `target` for `op`, with the per-operation fallthrough.
    ///
    /// 1. [`ALWAYS_BLOCKED`] is consulted first and returns before any
    ///    configured entry is reachable — that ordering is the mechanism by
    ///    which configuration cannot lift it.
    /// 2. Otherwise, **any** configured block covering `target` refuses it.
    ///    Specificity does not enter this step; see the module docs.
    /// 3. Otherwise, any configured allow covering `target` permits it.
    /// 4. If nothing covers `target`, a mutating operation is refused and a
    ///    read is permitted (see the module docs).
    pub fn evaluate(&self, target: Target<'_>, op: Operation) -> Decision {
        self.evaluate_with(target, op, op.is_mutating(), |_| true)
    }

    /// [`evaluate`](Self::evaluate) with a **closed** fallthrough: a target no
    /// configured entry covers is refused whatever `op` is. This is the node
    /// helper's path policy (§5.3 of the helper spec), where reads and writes
    /// both require an allow entry. Steps 1–3 are identical.
    pub fn evaluate_closed(&self, target: Target<'_>, op: Operation) -> Decision {
        self.evaluate_with(target, op, true, |_| true)
    }

    /// An admin's read of `target` inside the policy roots (H4.1, H4.3).
    ///
    /// 1. Of [`ALWAYS_BLOCKED`], only an entry whose floor rule binds an
    ///    admin read ([`crate::floor::refuses`]) refuses: `/run/secrets` does,
    ///    `docker/system` is lifted.
    /// 2. Any configured block covering `target` refuses it, as in
    ///    [`evaluate`](Self::evaluate).
    /// 3. A path inside a snapshot directory is held to what its original is:
    ///    steps 1 and 2 refuse it when they refuse any live path it may be a
    ///    copy of ([`crate::floor::snapshot_live_paths`]), so a block on
    ///    `<dir>/x` also covers `<dir>/.zfs/snapshot/<s>/x`.
    /// 4. Otherwise the read is permitted: the closed fallthrough of
    ///    [`evaluate_closed`](Self::evaluate_closed) (an allow entry required)
    ///    does not apply.
    ///
    /// A mutating `op` is never relaxed: it is evaluated as
    /// [`evaluate_closed`](Self::evaluate_closed) evaluates it.
    pub fn evaluate_read_admin(&self, target: Target<'_>, op: Operation) -> Decision {
        if op.is_mutating() {
            return self.evaluate_closed(target, op);
        }
        let applies = |hard: &Rule| {
            crate::floor::refuses(
                crate::floor::FloorRule::for_hard_block(hard.source()),
                op,
                crate::proto::role::CallerKind::Admin,
            )
        };
        let decision = self.evaluate_with(target, op, false, applies);
        if let (Decision::Allow, Target::Path(abs)) = (&decision, target) {
            for live in crate::floor::snapshot_live_paths(abs) {
                if let Decision::Deny(mut r) =
                    self.evaluate_with(Target::Path(&live), op, false, applies)
                {
                    r.reason = format!("a snapshot copy of {live}, which is refused: {}", r.reason);
                    r.target = target.to_string();
                    return Decision::Deny(r);
                }
            }
        }
        decision
    }

    /// An admin's storage identity lookup of `target`: which dataset or
    /// subvolume holds a path, its mountpoint, its kind, size and mode. Only
    /// the ops that return such identity facts, never content, reach it
    /// ([`crate::ops::check_identity`], sealed to `zfs.resolve_path`,
    /// `btrfs.subvolume_show`, `path.stat` and `path.resolve`).
    ///
    /// 1. Of [`ALWAYS_BLOCKED`], only an entry whose floor rule binds an
    ///    admin read ([`crate::floor::refuses`]) refuses, as in
    ///    [`evaluate_read_admin`](Self::evaluate_read_admin): `/run/secrets`
    ///    does, `docker/system` is lifted.
    /// 2. Otherwise the lookup is permitted. No configured entry takes part:
    ///    a block binds a mutation and a content read, and saying how a path
    ///    is stored is neither. Answering it wrong (a project on a dataset
    ///    reported as a plain directory) is worse than answering it.
    ///
    /// There is no `op`: the evaluation is a read by construction, and no
    /// mutation can be judged by it. The floor rules the caller applies after
    /// the path policy (`pseudo_fs`, `run_secrets`) are not part of this
    /// evaluation and still bind.
    pub fn evaluate_identity_admin(&self, target: Target<'_>) -> Decision {
        let op = Operation::Read;
        for rule in hard_blocks() {
            if rule.covers(target)
                && crate::floor::refuses(
                    crate::floor::FloorRule::for_hard_block(rule.source()),
                    op,
                    crate::proto::role::CallerKind::Admin,
                )
            {
                return Decision::Deny(rule.deny_reason(DenySource::Hardcoded, target, op));
            }
        }
        Decision::Allow
    }

    /// An admin's op on `target`, inside a policy root or outside every root
    /// (D7, the absolute path form).
    ///
    /// - A read is [`evaluate_read_admin`](Self::evaluate_read_admin).
    /// - A mutation is refused by every compiled-in block (`docker/system`
    ///   and `/run/secrets` both bind it) and by any configured block covering
    ///   `target`; otherwise it is permitted. An allow entry is not required:
    ///   a mutation no allow entry covers ([`lists`](Self::lists) is false),
    ///   in a root or outside them, is one the controller asks approval for
    ///   (`write_unlisted_path`), and that approval stands in for the entry.
    pub fn evaluate_admin(&self, target: Target<'_>, op: Operation) -> Decision {
        if op.is_mutating() {
            self.evaluate_with(target, op, false, |_| true)
        } else {
            self.evaluate_read_admin(target, op)
        }
    }

    /// Whether a configured allow entry covers `target`. Says nothing of the
    /// blocks: a listed target may still be refused.
    pub fn lists(&self, target: Target<'_>) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.kind == RuleKind::Allow && rule.covers(target))
    }

    /// Steps 1 to 4, with `applies` deciding which compiled-in blocks take
    /// part in step 1.
    fn evaluate_with(
        &self,
        target: Target<'_>,
        op: Operation,
        closed: bool,
        applies: impl Fn(&Rule) -> bool,
    ) -> Decision {
        for rule in hard_blocks() {
            if rule.covers(target) && applies(rule) {
                return Decision::Deny(rule.deny_reason(DenySource::Hardcoded, target, op));
            }
        }

        // A block covering the target denies it, whatever else covers it.
        // Specificity is used only to choose which of several covering blocks
        // names itself in the denial — the most specific one is the most
        // informative — so the *decision* stays independent of both insertion
        // order and pattern shape.
        let mut blocked: Option<&Rule> = None;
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
        if closed {
            return Decision::Deny(DenyReason {
                source: DenySource::NotAllowed,
                pattern: None,
                reason: if op.is_mutating() {
                    format!(
                        "no {} allow entry covers this target; mutating operations are denied \
                         by default",
                        target.namespace()
                    )
                } else {
                    format!(
                        "no {} allow entry covers this target; this policy admits only listed \
                         subtrees",
                        target.namespace()
                    )
                },
                target: target.to_string(),
                operation: op,
            });
        }
        Decision::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(s: &str) -> NormPath {
        NormPath::parse(s).unwrap()
    }

    fn set(allows: &[&str], blocks: &[&str]) -> RuleSet {
        let mut set = RuleSet::new();
        for a in allows {
            set.push(Rule::allow_pattern(Namespace::Path, a).unwrap());
        }
        for b in blocks {
            set.push(Rule::block_pattern(Namespace::Path, b).unwrap());
        }
        set
    }

    /// The helper's reads are closed where the controller's are open; the
    /// allow and block steps are the same code.
    #[test]
    fn closed_fallthrough_refuses_an_unlisted_read_and_open_permits_it() {
        let rules = set(&["/pool1/docker"], &["/pool1/docker/hl-ctrl"]);
        let unlisted = path("/pool3/other");
        assert!(
            rules
                .evaluate(Target::Path(&unlisted), Operation::Read)
                .is_allowed()
        );
        let d = rules.evaluate_closed(Target::Path(&unlisted), Operation::Read);
        match d {
            Decision::Deny(reason) => {
                assert_eq!(reason.source, DenySource::NotAllowed);
                assert_eq!(reason.operation, Operation::Read);
            }
            Decision::Allow => panic!("closed evaluation permitted an unlisted read"),
        }

        let listed = path("/pool1/docker/app/compose.yaml");
        assert!(
            rules
                .evaluate_closed(Target::Path(&listed), Operation::Read)
                .is_allowed()
        );
        let blocked = path("/pool1/docker/hl-ctrl/x");
        assert!(
            !rules
                .evaluate_closed(Target::Path(&blocked), Operation::Read)
                .is_allowed()
        );
    }

    #[test]
    fn hard_blocks_apply_under_a_closed_evaluation_too() {
        let rules = set(&["/pool1"], &[]);
        let p = path("/pool1/docker/system/abc");
        match rules.evaluate_closed(Target::Path(&p), Operation::Read) {
            Decision::Deny(r) => assert_eq!(r.source, DenySource::Hardcoded),
            Decision::Allow => panic!("hard block lifted"),
        }
    }

    #[test]
    fn an_admin_needs_no_allow_but_meets_every_block() {
        let rules = set(&["/pool1/docker"], &["/etc/hlctrl", "/bulk/media/private"]);
        let eval = |s: &str, op| rules.evaluate_admin(Target::Path(&path(s)), op);
        for op in [Operation::Read, Operation::Mutate, Operation::Destroy] {
            assert!(eval("/etc/nginx/nginx.conf", op).is_allowed(), "{op}");
            match eval("/etc/hlctrl/policy.yaml", op) {
                Decision::Deny(r) => assert_eq!(r.source, DenySource::Block, "{op}"),
                Decision::Allow => panic!("block_paths lifted outside the roots ({op})"),
            }
            match eval("/run/secrets/db", op) {
                Decision::Deny(r) => assert_eq!(r.source, DenySource::Hardcoded, "{op}"),
                Decision::Allow => panic!("run_secrets lifted outside the roots ({op})"),
            }
        }
        // dockerd's tree: read lifted, mutation refused.
        assert!(eval("/var/lib/docker/system/x", Operation::Read).is_allowed());
        assert!(!eval("/var/lib/docker/system/x", Operation::Mutate).is_allowed());
        // Inside a root no allow entry covers (a data root): admitted, unlisted.
        let media = path("/bulk/media/films/a.mkv");
        assert!(eval("/bulk/media/films/a.mkv", Operation::Mutate).is_allowed());
        assert!(!rules.lists(Target::Path(&media)));
        assert!(rules.lists(Target::Path(&path("/pool1/docker/app/x"))));
        match eval("/bulk/media/private/x", Operation::Mutate) {
            Decision::Deny(r) => assert_eq!(r.source, DenySource::Block),
            Decision::Allow => panic!("block_paths lifted in a data root"),
        }
        // A tenant's evaluation stays closed.
        assert!(
            !rules
                .evaluate_closed(Target::Path(&media), Operation::Mutate)
                .is_allowed()
        );
    }

    #[test]
    fn an_admin_read_skips_the_allow_fallthrough_and_docker_system_only() {
        let rules = set(&["/pool1/docker"], &["/pool1/docker/hl-ctrl"]);
        let read = |s: &str| rules.evaluate_read_admin(Target::Path(&path(s)), Operation::Read);
        // No allow entry is needed.
        assert!(read("/pool3/other").is_allowed());
        assert!(read("/pool1/docker/app/compose.yaml").is_allowed());
        // dockerd's tree is lifted for an admin read.
        assert!(read("/pool1/docker/system/abc").is_allowed());
        // A configured block still refuses.
        match read("/pool1/docker/hl-ctrl/x") {
            Decision::Deny(r) => assert_eq!(r.source, DenySource::Block),
            Decision::Allow => panic!("block_paths lifted for an admin"),
        }
        // `/run/secrets` stays refused.
        match read("/run/secrets/db") {
            Decision::Deny(r) => assert_eq!(r.source, DenySource::Hardcoded),
            Decision::Allow => panic!("run_secrets lifted for an admin"),
        }
        // A snapshot copy of a blocked path is blocked.
        match read("/pool1/docker/.zfs/snapshot/s1/hl-ctrl/x") {
            Decision::Deny(r) => {
                assert_eq!(r.source, DenySource::Block);
                assert_eq!(r.target, "/pool1/docker/.zfs/snapshot/s1/hl-ctrl/x");
            }
            Decision::Allow => panic!("a snapshot copy escaped its block"),
        }
        assert!(read("/pool1/docker/.zfs/snapshot/s1/app/x").is_allowed());
        // A listing is a read too.
        assert!(
            rules
                .evaluate_read_admin(
                    Target::Path(&path("/pool1/docker/system/abc")),
                    Operation::Enumerate
                )
                .is_allowed()
        );
        // A mutation is never relaxed.
        for p in ["/pool3/other", "/pool1/docker/system/abc"] {
            assert!(
                !rules
                    .evaluate_read_admin(Target::Path(&path(p)), Operation::Mutate)
                    .is_allowed(),
                "{p}"
            );
        }
    }

    #[test]
    fn an_admin_identity_lookup_skips_every_configured_block_but_not_run_secrets() {
        let rules = set(&["/pool1/docker"], &["/pool1/docker/hl-ctrl"]);
        let look = |s: &str| rules.evaluate_identity_admin(Target::Path(&path(s)));
        assert!(look("/pool3/other").is_allowed());
        assert!(look("/pool1/docker/hl-ctrl/x").is_allowed());
        assert!(look("/pool1/docker/.zfs/snapshot/s1/hl-ctrl/x").is_allowed());
        assert!(look("/pool1/docker/system/abc").is_allowed());
        match look("/run/secrets/db") {
            Decision::Deny(r) => assert_eq!(r.source, DenySource::Hardcoded),
            Decision::Allow => panic!("run_secrets lifted for an identity lookup"),
        }
        // The same paths stay refused to an admin's read and to a tenant.
        assert!(
            !rules
                .evaluate_read_admin(
                    Target::Path(&path("/pool1/docker/hl-ctrl/x")),
                    Operation::Read
                )
                .is_allowed()
        );
        assert!(
            !rules
                .evaluate_closed(
                    Target::Path(&path("/pool1/docker/hl-ctrl/x")),
                    Operation::Read
                )
                .is_allowed()
        );

        // The dataset namespace: a configured block and dockerd's datasets.
        let mut ds = RuleSet::new();
        ds.push(Rule::block_literal(Namespace::Dataset, "tank/data/blocked").unwrap());
        for d in ["tank/data/blocked/x", "tank/docker/system/abc"] {
            let d = DatasetName::parse(d).unwrap();
            assert!(
                ds.evaluate_identity_admin(Target::Dataset(&d)).is_allowed(),
                "{d}"
            );
            assert!(
                !ds.evaluate(Target::Dataset(&d), Operation::Read)
                    .is_allowed(),
                "{d}"
            );
        }
    }

    #[test]
    fn hard_block_patterns_all_parse() {
        assert_eq!(hard_blocks().len(), ALWAYS_BLOCKED.len());
    }

    #[test]
    fn rule_accessors() {
        let r = Rule::block_literal(Namespace::Dataset, "tank/x").unwrap();
        assert_eq!(r.kind(), RuleKind::Block);
        assert_eq!(r.namespace(), Namespace::Dataset);
        assert_eq!(r.source(), "tank/x");
        let d = DatasetName::parse("tank/x/y").unwrap();
        assert!(r.covers(Target::Dataset(&d)));
    }
}
