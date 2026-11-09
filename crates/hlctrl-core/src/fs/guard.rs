//! The path guard: a **pure** policy module — no I/O, no async, no `SshRunner`
//! — evaluated before any command is built.
//!
//! The governing contract is `docs/operation-safety-architecture.md` §8. The
//! grammar, the matcher and the allow/block evaluation live in
//! [`hlctrl_priv::guard`], shared with the node helper so a pattern means the
//! same thing on the controller and on a node; that module's docs carry the
//! model (default-deny, inheriting allows, overriding blocks, the two
//! namespaces, literal vs pattern entries, case folding, and
//! [`ALWAYS_BLOCKED`]). This module re-exports those types at their
//! established paths and adds what only the controller needs:
//!
//! - [`PathGuard`], a [`RuleSet`] plus the `fs.redact` entries from the node
//!   policy, which change what a permitted read *returns*, never whether it is permitted;
//! - [`Outcome`], a decision with [`Operation::denial_effect`] applied, and
//!   its conversion into [`FsError`];
//! - [`EnumerationFilter`], which hides and counts denied listing entries.
//!
//! The fallthrough here is the controller's: reads are broad, mutations are
//! default-deny ([`RuleSet::evaluate`]). The helper's path policy is closed in
//! both directions ([`RuleSet::evaluate_closed`]).

use crate::files::redact::RedactSpec;
use crate::fs::error::FsError;
use crate::fs::path::{DatasetName, NormPath};
use hlctrl_priv::proto::role::CallerKind;

pub use hlctrl_priv::guard::{
    ALWAYS_BLOCKED, CaseFold, Decision, DenialEffect, DenyReason, DenySource, HardBlock,
    MAX_PATTERN_SEGMENTS, Namespace, Operation, Pattern, PatternError, Rule, RuleKind, RuleSet,
    Segment, Target, glob_match, hard_blocks,
};

impl From<DenyReason> for FsError {
    fn from(reason: DenyReason) -> Self {
        FsError::Denied(reason.to_string())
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

/// The guard. Cheap to clone, `Send + Sync`, and immutable once built — the
/// only way to obtain one is [`PathGuardBuilder::build`].
///
/// [`PathGuard::new()`] is the *unconfigured* guard: nothing is allow-listed,
/// so every mutating operation is refused and reads are limited only by
/// [`ALWAYS_BLOCKED`]. A real node's guard is built from its inventory entry;
/// see [`crate::inventory::FsRules`].
#[derive(Debug, Clone, Default)]
pub struct PathGuard {
    rules: RuleSet,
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

    /// The redaction that applies to `path`, first configured match wins. A
    /// path inside a snapshot directory also takes the redaction of a live
    /// path it may be a copy of (`hlctrl_priv::floor::snapshot_live_paths`):
    /// an admin reading `.zfs/snapshot/<s>/x` sees `x` masked as it is.
    pub fn redaction_for(&self, path: &NormPath) -> Option<&RedactSpec> {
        let find = |p: &NormPath| {
            self.redactions
                .iter()
                .find(|(pattern, _)| pattern.matches(Target::Path(p), CaseFold::Insensitive))
                .map(|(_, spec)| spec)
        };
        find(path).or_else(|| {
            hlctrl_priv::floor::snapshot_live_paths(path)
                .iter()
                .find_map(find)
        })
    }

    /// Start building a configured guard.
    pub fn builder() -> PathGuardBuilder {
        PathGuardBuilder::default()
    }

    /// Evaluate `target` for `op`: [`RuleSet::evaluate`], with the
    /// controller's fallthrough (reads broad, mutations closed).
    pub fn evaluate(&self, target: Target<'_>, op: Operation) -> Decision {
        self.rules.evaluate(target, op)
    }

    /// [`evaluate`](Self::evaluate) for a caller of kind `caller`, as the
    /// helper judges it: an admin's op is [`RuleSet::evaluate_admin`] (no
    /// allow entry needed, every block binding a mutation; a read spared the
    /// `docker/system` hard block, and a snapshot copy held to the blocks on
    /// its live path); a tenant's is [`evaluate`](Self::evaluate).
    ///
    /// An admin's mutation of a path [`lists`](Self::lists) is false for is
    /// admitted here, and asks approval at the server (`write_unlisted_path`).
    pub fn evaluate_for(&self, target: Target<'_>, op: Operation, caller: CallerKind) -> Decision {
        match caller {
            CallerKind::Admin => self.rules.evaluate_admin(target, op),
            CallerKind::Tenant => self.evaluate(target, op),
        }
    }

    /// Whether an `fs.allow_paths` entry covers `target`
    /// ([`RuleSet::lists`]). An admin's mutation of a target no entry covers,
    /// in a root or outside them, asks approval (`write_unlisted_path`).
    pub fn lists(&self, target: Target<'_>) -> bool {
        self.rules.lists(target)
    }
    /// [`evaluate`](Self::evaluate) with [`Operation::denial_effect`] applied.
    /// This is the entry point callers should use.
    pub fn apply(&self, target: Target<'_>, op: Operation) -> Outcome {
        Self::outcome(self.evaluate(target, op), op)
    }

    /// [`apply`](Self::apply) for a caller of kind `caller`
    /// ([`evaluate_for`](Self::evaluate_for)): an admin's mutation needs no
    /// allow entry. A dataset mutation of an admin's that no
    /// `fs.allow_datasets` entry covers is admitted here and asks at the
    /// server (an `always` tool, or `write_unlisted_dataset`).
    pub fn apply_for(&self, target: Target<'_>, op: Operation, caller: CallerKind) -> Outcome {
        Self::outcome(self.evaluate_for(target, op, caller), op)
    }

    /// [`permits`](Self::permits) for a caller of kind `caller`
    /// ([`apply_for`](Self::apply_for)).
    pub fn permits_for(
        &self,
        target: Target<'_>,
        op: Operation,
        caller: CallerKind,
    ) -> Result<bool, FsError> {
        self.apply_for(target, op, caller).into_result()
    }

    fn outcome(decision: Decision, op: Operation) -> Outcome {
        match decision {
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
/// [`hlctrl_priv::guard`] for why neither is the default.
///
/// A malformed entry is an `Err`, never a dropped rule. A dropped **allow**
/// fails closed and gets noticed the first time an operation is refused; a
/// dropped **block** fails open and gets noticed by nobody. That asymmetry is
/// why every entry parses or the build fails.
#[derive(Debug, Clone, Default)]
pub struct PathGuardBuilder {
    rules: RuleSet,
    redactions: Vec<(Pattern, RedactSpec)>,
}

impl PathGuardBuilder {
    /// An empty configuration: default-deny for mutations.
    pub fn new() -> Self {
        Self::default()
    }

    /// Admit the object `value` names, taken **literally**, and everything
    /// beneath it ([`Rule::allow_literal`]).
    pub fn allow_literal(self, namespace: Namespace, value: &str) -> Result<Self, PatternError> {
        Ok(self.push(Rule::allow_literal(namespace, value)?))
    }

    /// Refuse the object `value` names, taken **literally**, and everything
    /// beneath it, overriding **every** allow entry that also covers it
    /// ([`Rule::block_literal`]).
    pub fn block_literal(self, namespace: Namespace, value: &str) -> Result<Self, PatternError> {
        Ok(self.push(Rule::block_literal(namespace, value)?))
    }

    /// Admit `pattern` — read as a **component-glob** — and everything
    /// beneath it ([`Rule::allow_pattern`]).
    ///
    /// Only for a caller whose input really is an expression, such as an
    /// operator's `fs_rules:` block. A caller holding a config *value* wants
    /// [`allow_literal`](Self::allow_literal): this grammar has no escape for
    /// a literal `*`, so a value containing one becomes a wildcard, and for an
    /// allow entry that is the fail-open direction.
    pub fn allow_pattern(self, namespace: Namespace, pattern: &str) -> Result<Self, PatternError> {
        Ok(self.push(Rule::allow_pattern(namespace, pattern)?))
    }

    /// Refuse `pattern` — read as a **component-glob** — and everything
    /// beneath it, overriding **every** allow entry that also covers it,
    /// including a deeper one ([`Rule::block_pattern`]).
    pub fn block_pattern(self, namespace: Namespace, pattern: &str) -> Result<Self, PatternError> {
        Ok(self.push(Rule::block_pattern(namespace, pattern)?))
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

    fn push(mut self, rule: Rule) -> Self {
        self.rules.push(rule);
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

    /// A spec distinguishable from any other by its one `mask_keys` glob.
    fn spec(tag: &str) -> RedactSpec {
        RedactSpec {
            mask_keys: vec![crate::files::redact::KeyGlob::new(tag).unwrap()],
            mask_paths: vec![],
            unmask_keys: vec![],
            unmask_paths: vec![],
            inline_secrets: crate::inventory::InlineSecrets::Allow,
        }
    }

    #[test]
    fn redaction_for_matches_exact_file_and_globs() {
        let guard = PathGuard::builder()
            .redact("/pool2/a/config.yml", spec("exact"))
            .unwrap()
            .redact("/pool2/b/**", spec("glob"))
            .unwrap()
            .build();
        let hit = |p: &str| guard.redaction_for(&path(p)).cloned();
        assert_eq!(hit("/pool2/a/config.yml"), Some(spec("exact")));
        assert_eq!(hit("/pool2/b/x/y.env"), Some(spec("glob")));
        assert_eq!(hit("/pool2/a/other.yml"), None);
        // Exact-file semantics: no implicit subtree.
        assert_eq!(hit("/pool2/a/config.yml/child"), None);
        assert_eq!(hit("/pool2/c/config.yml"), None);
    }

    #[test]
    fn redaction_for_first_match_wins_and_clone_keeps_it() {
        let guard = PathGuard::builder()
            .redact("/s/**", spec("first"))
            .unwrap()
            .redact("/s/a", spec("second"))
            .unwrap()
            .build()
            .clone();
        assert_eq!(guard.redaction_for(&path("/s/a")), Some(&spec("first")));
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
            PathGuard::builder().redact("/srv/*.env", spec("x")),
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
        assert_eq!(p("pool1/**"), 1);
        assert_eq!(p("pool1/docker/**"), 2);
        assert_eq!(p("pool1/docker/data"), 3);
        assert_eq!(p("pool1/*/data"), 3);
        assert_eq!(p("pool1/docker/data/hl-ctrl"), 4);
        let b = |s: &str| {
            Pattern::parse_block(Namespace::Dataset, s)
                .unwrap()
                .specificity()
        };
        assert_eq!(b("**/*-old"), 1);
        assert_eq!(b("pool1/*-old/data"), 3);
    }

    #[test]
    fn subtree_appends_one_double_star() {
        let p = Pattern::parse(Namespace::Dataset, "pool1/docker").unwrap();
        assert_eq!(p.subtree().to_string(), "pool1/docker/**");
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
            .allow_literal(Namespace::Dataset, "pool1/docker/data")
            .unwrap()
            .build();

        for op in ALL_OPS {
            assert!(!denied_path(&guard, "/srv/app", op));
            assert!(!denied_path(&guard, "/srv/app/data", op));
            assert!(!denied_path(&guard, "/srv/app/data/db/wal", op));
            assert!(!denied_dataset(&guard, "pool1/docker/data", op));
            assert!(!denied_dataset(
                &guard,
                "pool1/docker/data/hl-ctrl/db/wal",
                op
            ));
        }
        // Component-wise, still: `/srv/appX` is not under `/srv/app`.
        for op in MUTATING {
            assert!(denied_path(&guard, "/srv/appX", op));
            assert!(denied_dataset(&guard, "pool1/docker/dataX", op));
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
            .allow(Namespace::Dataset, "pool1/docker/data")
            .unwrap()
            .build();
        for name in [
            "pool1/docker/data",
            "pool1/docker/data/hl-ctrl",
            "pool1/docker/data/hl-ctrl/db",
            "pool1/docker/data/a/b/c/d/e/f/g",
        ] {
            for op in ALL_OPS {
                assert!(!denied_dataset(&guard, name, op), "{name} / {op}");
            }
        }
    }

    #[test]
    fn allow_does_not_reach_outside_its_subtree() {
        let guard = PathGuard::builder()
            .allow(Namespace::Dataset, "pool1/docker/data")
            .unwrap()
            .build();
        for name in ["pool1", "pool1/docker", "pool1/docker/dataX", "pool1/other"] {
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
            .allow(Namespace::Dataset, "pool1/docker/data")
            .unwrap()
            .block(Namespace::Dataset, "pool1/docker/data/hl-ctrl")
            .unwrap()
            .build();
        assert!(!denied_dataset(
            &guard,
            "pool1/docker/data/other",
            Operation::Destroy
        ));
        for name in [
            "pool1/docker/data/hl-ctrl",
            "pool1/docker/data/hl-ctrl/db",
            "pool1/docker/data/hl-ctrl/db/wal",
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
            .allow(Namespace::Dataset, "pool1/docker/data")
            .unwrap()
            .block(Namespace::Dataset, "pool1/docker/data/hl-ctrl")
            .unwrap()
            .allow(Namespace::Dataset, "pool1/docker/data/hl-ctrl/scratch")
            .unwrap()
            .build();
        assert!(!denied_dataset(
            &guard,
            "pool1/docker/data/other",
            Operation::Destroy
        ));
        for name in [
            "pool1/docker/data/hl-ctrl",
            "pool1/docker/data/hl-ctrl/db",
            "pool1/docker/data/hl-ctrl/scratch",
            "pool1/docker/data/hl-ctrl/scratch/deep/er",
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
            .allow(Namespace::Dataset, "pool1/apps")
            .unwrap()
            .block(Namespace::Dataset, "**/secrets")
            .unwrap()
            .build();
        for name in [
            "pool1/apps/secrets",
            "pool1/apps/secrets/db",
            "pool1/apps/a/b/c/secrets",
        ] {
            for op in ALL_OPS {
                assert!(denied_dataset(&guard, name, op), "{name} / {op}");
            }
        }
        assert!(!denied_dataset(
            &guard,
            "pool1/apps/public",
            Operation::Destroy
        ));
    }

    /// Block-beats-allow does not depend on where either sits: a block at any
    /// depth beats an allow at any depth, in both directions.
    #[test]
    fn a_block_at_any_depth_beats_an_allow_at_any_depth() {
        // (allow, block, a target both cover)
        let cases: [(&str, &str, &str); 5] = [
            ("pool1/apps", "**/secrets", "pool1/apps/secrets"),
            ("pool1/apps/a/b/c", "pool1", "pool1/apps/a/b/c/d"),
            ("**", "pool1/apps/deep/thing", "pool1/apps/deep/thing"),
            ("pool1/**", "**", "pool1/anything"),
            ("pool1/apps/x", "pool1/apps/x", "pool1/apps/x/y"),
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
            .allow(Namespace::Dataset, "pool1/docker/data")
            .unwrap()
            .block(Namespace::Dataset, "pool1/docker/data/hl-ctrl")
            .unwrap()
            .allow(Namespace::Dataset, "pool1/docker/data/hl-ctrl/scratch")
            .unwrap()
            .build();
        let backwards = PathGuard::builder()
            .allow(Namespace::Dataset, "pool1/docker/data/hl-ctrl/scratch")
            .unwrap()
            .block(Namespace::Dataset, "pool1/docker/data/hl-ctrl")
            .unwrap()
            .allow(Namespace::Dataset, "pool1/docker/data")
            .unwrap()
            .build();
        for name in [
            "pool1/docker/data",
            "pool1/docker/data/hl-ctrl",
            "pool1/docker/data/hl-ctrl/db",
            "pool1/docker/data/hl-ctrl/scratch",
            "pool1/other",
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
            .allow(Namespace::Dataset, "pool1/docker")
            .unwrap()
            .block(Namespace::Dataset, "pool1/docker")
            .unwrap()
            .build();
        assert!(denied_dataset(&guard, "pool1/docker/x", Operation::Read));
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
                    .allow(Namespace::Dataset, "pool1/docker/data")
                    .unwrap()
                    .build();
                let mut name = "pool1/docker/data".to_string();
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
                    .allow(Namespace::Dataset, "pool1/docker/data")
                    .unwrap()
                    .block(Namespace::Dataset, "pool1/docker/data/hl-ctrl")
                    .unwrap()
                    .build();
                let mut name = "pool1/docker/data/hl-ctrl".to_string();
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
