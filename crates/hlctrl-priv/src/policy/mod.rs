//! Node policy (§5): the file's shape, its validation, and (with the `server`
//! feature) its loading with the §5.4 startup refusals.
//!
//! - [`schema`] — the serde types of `/etc/hlctrl/policy.yaml`, also the wire
//!   shape of `meta.policy_get`.
//! - [`Policy`] — a validated policy: every §5.2 rule that needs no I/O
//!   (names, normalized paths, forbidden and overlapping roots, patterns in
//!   the guard grammar, every `allow_paths` entry beneath a root, profiles
//!   defined before use). Pure, so the controller can validate what a node
//!   hands back.
//! - `load` (server only) — reads the file, checks ownership and modes, the
//!   runtime directories, `protected_hardlinks`, that `peer_uid` exists and
//!   that every root is a real directory reached without a symlink.

pub mod caps;
pub mod classes;
pub mod schema;

#[cfg(feature = "server")]
pub mod load;

use std::collections::BTreeMap;

use crate::guard::{Namespace, Pattern, PatternError, Rule, RuleSet, Segment};
use crate::path::NormPath;
use crate::proto::types::{NameError, RootName};
use schema::{ComposeSection, FsSection, PolicyFile, PolicyWarning, RedactRule};

pub use schema::POLICY_VERSION;

/// The paths no root may equal, contain or lie under (§5.4 item 4). `/` is
/// equality-only, since every path descends from it.
pub const FORBIDDEN_ROOTS: &[&str] = &[
    "/etc", "/usr", "/boot", "/root", "/run", "/proc", "/sys", "/dev",
];

/// Why a policy was refused (§5.2, §5.4 item 7). Pure: the I/O refusals are
/// `load::LoadError`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("policy version {found} is not supported; this helper reads version {POLICY_VERSION}")]
    Version { found: u32 },
    #[error("peer_uid must not be 0")]
    PeerUidZero,
    #[error("root {name}: path {path:?} {rule}")]
    RootPath {
        name: RootName,
        path: String,
        rule: &'static str,
    },
    #[error("root {name}: {path} is forbidden: it equals, contains or lies under {forbidden}")]
    RootForbidden {
        name: RootName,
        path: String,
        forbidden: &'static str,
    },
    #[error("roots {a} ({a_path}) and {b} ({b_path}) overlap")]
    RootsOverlap {
        a: RootName,
        a_path: String,
        b: RootName,
        b_path: String,
    },
    #[error("fs.{field}: {source}")]
    Pattern {
        field: &'static str,
        #[source]
        source: PatternError,
    },
    #[error("fs.allow_paths entry {pattern:?} lies under no root")]
    AllowPathOutsideRoots { pattern: String },
    #[error("fs.redact[{index}].path: {source}")]
    Redact {
        index: usize,
        #[source]
        source: PatternError,
    },
    /// `compose.pull_budget_secs` is zero or above [`MAX_PULL_BUDGET_SECS`].
    #[error("compose.pull_budget_secs {value}: must be from 1 to {MAX_PULL_BUDGET_SECS} (seconds)")]
    PullBudget { value: u64 },
    #[error("{what}: {source}")]
    Name {
        what: &'static str,
        #[source]
        source: NameError,
    },
    /// The `update` section: `field` is `registry_url` or `public_key`.
    #[error("update.{field} {rule}")]
    Update {
        field: &'static str,
        rule: &'static str,
    },
    /// `snapshots.pre_ttl` is not a [`SnapshotTtl`].
    #[error("snapshots.pre_ttl {value:?} {rule}")]
    PreTtl { value: String, rule: &'static str },
    /// `sanoid.config` is not an absolute, normalized path to a file named
    /// `sanoid.conf`.
    #[error("sanoid.config {value:?} {rule}")]
    Sanoid { value: String, rule: &'static str },
    /// A `btrfs.subvolumes` entry that is not in the allow grammar.
    #[error("btrfs.subvolumes: {source}")]
    BtrfsPattern {
        #[source]
        source: PatternError,
    },
    #[error("btrfs.subvolumes entry {pattern:?} lies under no root")]
    BtrfsOutsideRoots { pattern: String },
}

/// The file name sanoid reads inside its `--configdir`.
pub const SANOID_CONF_NAME: &str = "sanoid.conf";

/// The validated `sanoid` section (§11.12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sanoid {
    dir: NormPath,
}

impl Sanoid {
    /// Validate the section.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Sanoid`] naming the rule `config` broke.
    pub fn from_section(s: &schema::SanoidSection) -> Result<Self, PolicyError> {
        let refuse = |rule: &'static str| PolicyError::Sanoid {
            value: s.config.clone(),
            rule,
        };
        let path = normalized_abs(&s.config).map_err(refuse)?;
        if path.file_name() != Some(SANOID_CONF_NAME) {
            return Err(refuse("must name a file called sanoid.conf"));
        }
        let dir = path
            .parent()
            .filter(|d| d.depth() > 0)
            .ok_or_else(|| refuse("must be inside a directory other than /"))?;
        Ok(Self { dir })
    }

    /// The directory holding `sanoid.conf` and `sanoid.defaults.conf`: the
    /// `--configdir` sanoid reads.
    pub fn dir(&self) -> &NormPath {
        &self.dir
    }
}

/// The `dredge:ttl` stamped on a pre-op snapshot (one whose dataset sets or
/// inherits none) when the policy has no `snapshots.pre_ttl`.
pub const DEFAULT_PRE_SNAPSHOT_TTL: &str = "14d";

/// The type of `snapshots.pre_ttl`; defined with the `zfs.snapshot` wire
/// types, whose `ttl` param is the same value.
pub use crate::proto::zfs_ops::SnapshotTtl;

/// The validated `update` section (§11.2, `helper.update`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    registry_url: String,
    public_key: [u8; 32],
    channel: schema::UpdateChannel,
}

impl Update {
    /// Validate the section.
    ///
    /// # Errors
    ///
    /// [`PolicyError::Update`] naming the field and the rule it broke.
    pub fn from_section(s: &schema::UpdateSection) -> Result<Self, PolicyError> {
        check_registry_url(&s.registry_url).map_err(|rule| PolicyError::Update {
            field: "registry_url",
            rule,
        })?;
        Ok(Self {
            registry_url: s.registry_url.clone(),
            public_key: decode_public_key(&s.public_key).map_err(|rule| PolicyError::Update {
                field: "public_key",
                rule,
            })?,
            channel: s.channel,
        })
    }

    /// The generic package base: `https://`, no trailing `/`.
    pub fn registry_url(&self) -> &str {
        &self.registry_url
    }

    /// The raw Ed25519 public key.
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    pub fn channel(&self) -> schema::UpdateChannel {
        self.channel
    }
}

/// Whether `url` is an `https://` URL of `[A-Za-z0-9._~/:-]` only (so no
/// userinfo `@`, query `?`, fragment `#`, escape `%` or space), at most 512
/// bytes, with a host, an optional numeric port, and a path of non-empty
/// components none of which is `.` or `..`, and no trailing `/`.
fn check_registry_url(url: &str) -> Result<(), &'static str> {
    if url.len() > 512 {
        return Err("must be at most 512 bytes");
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or("must start with https://")?;
    if !rest
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'/' | b':' | b'-'))
    {
        return Err("must be of [A-Za-z0-9._~/:-] only (no userinfo, query, fragment or escapes)");
    }
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (rest, None),
    };
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty()
        || host.starts_with(['-', '.'])
        || host.ends_with(['-', '.'])
        || host.contains("..")
        || host.contains(['_', '~'])
    {
        return Err("must name a host of [A-Za-z0-9.-]");
    }
    if let Some(port) = port
        && (port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("must have a numeric port, if any");
    }
    if let Some(path) = path {
        if path.is_empty() || path.ends_with('/') {
            return Err("must not end in /");
        }
        if path
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == ".." || c.contains(':'))
        {
            return Err("must have a path of non-empty components, none `.`, `..` or with `:`");
        }
    }
    Ok(())
}

/// The raw 32-byte key from its standard (padded) base64.
fn decode_public_key(s: &str) -> Result<[u8; 32], &'static str> {
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|_| "must be standard base64")?;
    <[u8; 32]>::try_from(raw.as_slice())
        .map_err(|_| "must decode to exactly 32 bytes (a raw Ed25519 public key)")
}

/// One root, validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    pub path: NormPath,
    pub projects: bool,
}

/// A bind profile's host-path entry (§5.2): an exact path, or a whole
/// subtree when written `<path>/**`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPathEntry {
    Exact(NormPath),
    Subtree(NormPath),
}

impl HostPathEntry {
    /// Parse an entry: absolute and normalized, optionally ending `/**`.
    ///
    /// # Errors
    ///
    /// The rule the value broke.
    pub fn parse(s: &str) -> Result<Self, &'static str> {
        if s == "/**" {
            return Ok(HostPathEntry::Subtree(
                NormPath::parse("/").map_err(|_| "unreachable")?,
            ));
        }
        let entry = match s.strip_suffix("/**") {
            Some("/") => return Err("must be normalized (no `.`, `//`, or trailing `/`)"),
            Some(base) => HostPathEntry::Subtree(normalized_abs(base)?),
            None => HostPathEntry::Exact(normalized_abs(s)?),
        };
        // The grammar has exactly one wildcard, the trailing `/**`; a `*`
        // anywhere else would be a literal directory name, which nobody
        // means, so it is refused rather than matched literally.
        if entry.path().components().iter().any(|c| c.contains('*')) {
            return Err("may use `*` only as a trailing `/**`");
        }
        Ok(entry)
    }

    /// Whether `path` is covered: equal for an exact entry; equal or beneath
    /// for a subtree.
    pub fn matches(&self, path: &NormPath) -> bool {
        match self {
            HostPathEntry::Exact(p) => p == path,
            HostPathEntry::Subtree(base) => is_at_or_beneath(path, base),
        }
    }

    /// The path the entry names.
    pub fn path(&self) -> &NormPath {
        match self {
            HostPathEntry::Exact(p) | HostPathEntry::Subtree(p) => p,
        }
    }
}

/// The subtrees of a docker data root's `system/` directory a
/// `docker_state` profile may admit: image metadata and per-container state
/// (container log files, and the metadata a container-metrics collector
/// reads on a ZFS graph driver).
/// Everything else there (`volumes`, `overlay2`, `buildkit`, `network`,
/// `plugins`, `swarm`, `tmp`, ...) stays behind the floor.
pub const DOCKER_STATE_SUBTREES: &[&str] = &["image", "containers"];

/// Whether `path` lies in docker's image or container state: it has at least
/// one `docker/system` pair of components (in any case, as the floor matches
/// them), and every such pair is followed by a component in
/// [`DOCKER_STATE_SUBTREES`] (exact case).
pub fn is_docker_state_path(path: &NormPath) -> bool {
    let c = path.components();
    let mut seen = false;
    for i in 0..c.len().saturating_sub(1) {
        if c[i].eq_ignore_ascii_case("docker") && c[i + 1].eq_ignore_ascii_case("system") {
            seen = true;
            if !c
                .get(i + 2)
                .is_some_and(|s| DOCKER_STATE_SUBTREES.contains(&s.as_str()))
            {
                return false;
            }
        }
    }
    seen
}

/// The `compose` section, validated (§10.10): the node's compose facts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Compose {
    pull_budget: Option<std::time::Duration>,
}

/// The pull budget of a compose operation when the policy sets no
/// `compose.pull_budget_secs`: some images (ML frameworks) are tens of
/// gigabytes.
pub const DEFAULT_PULL_BUDGET: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// The most `compose.pull_budget_secs` may name, in seconds (two hours): the
/// pulls run under the project's exclusive lock.
pub const MAX_PULL_BUDGET_SECS: u64 = 2 * 60 * 60;

impl Compose {
    /// The longest all the image pulls of one compose operation may take
    /// together: `compose.pull_budget_secs`, or [`DEFAULT_PULL_BUDGET`].
    pub fn pull_budget(&self) -> std::time::Duration {
        self.pull_budget.unwrap_or(DEFAULT_PULL_BUDGET)
    }
}

fn validate_compose(compose: &ComposeSection) -> Result<Compose, PolicyError> {
    let pull_budget = compose
        .pull_budget_secs
        .map(|secs| match secs {
            1..=MAX_PULL_BUDGET_SECS => Ok(std::time::Duration::from_secs(secs)),
            value => Err(PolicyError::PullBudget { value }),
        })
        .transpose()?;
    Ok(Compose { pull_budget })
}

/// A validated policy.
#[derive(Debug, Clone)]
pub struct Policy {
    file: PolicyFile,
    roots: BTreeMap<RootName, Root>,
    path_rules: RuleSet,
    dataset_rules: RuleSet,
    redact: Vec<(Pattern, RedactRule)>,
    compose: Compose,
    warnings: Vec<PolicyWarning>,
    update: Option<Update>,
    sanoid: Option<Sanoid>,
    btrfs_subvolumes: Option<RuleSet>,
    pre_snapshot_ttl: SnapshotTtl,
}

impl Policy {
    /// Validate a parsed file (§5.2, and §5.4 item 7 as far as it needs no
    /// I/O).
    ///
    /// # Errors
    ///
    /// The first [`PolicyError`] found. A policy with any error is refused
    /// whole: a dropped entry would fail open.
    pub fn from_file(file: PolicyFile) -> Result<Self, PolicyError> {
        if file.version != POLICY_VERSION {
            return Err(PolicyError::Version {
                found: file.version,
            });
        }
        if file.peer_uid == 0 {
            return Err(PolicyError::PeerUidZero);
        }

        // Roots: normalized, not forbidden, not overlapping.
        let mut roots = BTreeMap::new();
        for (name, entry) in &file.roots {
            let path = normalized_abs(&entry.path).map_err(|rule| PolicyError::RootPath {
                name: name.clone(),
                path: entry.path.clone(),
                rule,
            })?;
            if let Some(forbidden) = forbidden_root(&path) {
                return Err(PolicyError::RootForbidden {
                    name: name.clone(),
                    path: entry.path.clone(),
                    forbidden,
                });
            }
            roots.insert(
                name.clone(),
                Root {
                    path,
                    projects: entry.projects,
                },
            );
        }
        let names: Vec<&RootName> = roots.keys().collect();
        for (i, a) in names.iter().enumerate() {
            for b in &names[i + 1..] {
                let (pa, pb) = (&roots[*a].path, &roots[*b].path);
                if is_at_or_beneath(pa, pb) || is_at_or_beneath(pb, pa) {
                    return Err(PolicyError::RootsOverlap {
                        a: (*a).clone(),
                        a_path: pa.to_string(),
                        b: (*b).clone(),
                        b_path: pb.to_string(),
                    });
                }
            }
        }

        // fs: the guard grammar, allow entries beneath a root.
        let (path_rules, dataset_rules, redact) = compile_fs(&file.fs, &roots)?;

        let compose = validate_compose(&file.compose)?;
        let warnings = file.retired_warnings();
        let update = file.update.as_ref().map(Update::from_section).transpose()?;
        let sanoid = file.sanoid.as_ref().map(Sanoid::from_section).transpose()?;
        let btrfs_subvolumes = file
            .btrfs
            .as_ref()
            .map(|b| compile_btrfs(&b.subvolumes, &roots))
            .transpose()?;
        let raw_ttl = file
            .snapshots
            .as_ref()
            .and_then(|s| s.pre_ttl.as_deref())
            .unwrap_or(DEFAULT_PRE_SNAPSHOT_TTL);
        let pre_snapshot_ttl = SnapshotTtl::parse(raw_ttl).map_err(|rule| PolicyError::PreTtl {
            value: raw_ttl.to_string(),
            rule,
        })?;

        Ok(Self {
            file,
            roots,
            path_rules,
            dataset_rules,
            redact,
            compose,
            warnings,
            update,
            sanoid,
            btrfs_subvolumes,
            pre_snapshot_ttl,
        })
    }

    /// The `dredge:ttl` `zfs.snapshot` stamps on each pre-op snapshot whose
    /// dataset sets or inherits none: `snapshots.pre_ttl`, or
    /// [`DEFAULT_PRE_SNAPSHOT_TTL`].
    pub fn pre_snapshot_ttl(&self) -> &SnapshotTtl {
        &self.pre_snapshot_ttl
    }

    /// The `update` section, when the policy has one: `helper.update` is
    /// `unavailable` without it.
    pub fn update(&self) -> Option<&Update> {
        self.update.as_ref()
    }

    /// The `sanoid` section, when the policy has one: every `sanoid.*` op is
    /// refused without it.
    pub fn sanoid(&self) -> Option<&Sanoid> {
        self.sanoid.as_ref()
    }

    /// The compiled `btrfs.subvolumes` allow-list, when the policy has a
    /// `btrfs` section: every btrfs subvolume create and delete is refused
    /// without one. Evaluate with [`RuleSet::evaluate_closed`].
    pub fn btrfs_subvolumes(&self) -> Option<&RuleSet> {
        self.btrfs_subvolumes.as_ref()
    }

    pub fn peer_uid(&self) -> u32 {
        self.file.peer_uid
    }

    pub fn roots(&self) -> &BTreeMap<RootName, Root> {
        &self.roots
    }

    pub fn root(&self, name: &RootName) -> Option<&Root> {
        self.roots.get(name)
    }

    /// The compiled `allow_paths` / `block_paths`. Evaluate with
    /// [`RuleSet::evaluate_closed`]: reads and writes both need an allow (§5.3).
    pub fn path_rules(&self) -> &RuleSet {
        &self.path_rules
    }

    /// The compiled `allow_datasets` / `block_datasets`.
    pub fn dataset_rules(&self) -> &RuleSet {
        &self.dataset_rules
    }

    /// The redact rules with their compiled path patterns, in file order.
    pub fn redact(&self) -> &[(Pattern, RedactRule)] {
        &self.redact
    }

    /// Whether an `fs.redact` rule covers `abs`: a file the controller serves
    /// masked, never as it is.
    /// Matched as the controller matches it
    /// (`PathGuard::redaction_for`), case-insensitively, and so for a path
    /// inside a snapshot directory also on each live path it may be a copy
    /// of ([`crate::floor::snapshot_live_paths`]).
    pub fn redacts(&self, abs: &NormPath) -> bool {
        let covers = |p: &NormPath| {
            self.redact.iter().any(|(pattern, _)| {
                pattern.matches(
                    crate::guard::Target::Path(p),
                    crate::guard::CaseFold::Insensitive,
                )
            })
        };
        covers(abs) || crate::floor::snapshot_live_paths(abs).iter().any(covers)
    }

    /// The `compose` section: the pull budget.
    pub fn compose(&self) -> &Compose {
        &self.compose
    }

    /// The retired keys the file still sets: logged at load and on
    /// `policy.sync`, printed by `check-policy`, returned by `policy.sync`.
    pub fn warnings(&self) -> &[PolicyWarning] {
        &self.warnings
    }

    /// The validated file, as `meta.policy_get` returns it.
    pub fn file(&self) -> &PolicyFile {
        &self.file
    }
}

/// Parse `s` as an absolute path that is already normalized: no `.`, `..`,
/// empty or trailing component, at most 4096 bytes.
fn normalized_abs(s: &str) -> Result<NormPath, &'static str> {
    if !s.starts_with('/') {
        return Err("must be absolute");
    }
    if s.len() > 4096 {
        return Err("must be at most 4096 bytes");
    }
    let path = NormPath::parse(s).map_err(|_| "must be a valid path without `..`")?;
    if path.to_string() != s {
        return Err("must be normalized (no `.`, `//`, or trailing `/`)");
    }
    Ok(path)
}

/// Whether `path` equals `base` or lies beneath it, component-wise.
pub fn is_at_or_beneath(path: &NormPath, base: &NormPath) -> bool {
    path.components().starts_with(base.components())
}

/// The forbidden path `path` equals, contains or lies under (§5.4 item 4),
/// with `/` equality-only.
pub fn forbidden_root(path: &NormPath) -> Option<&'static str> {
    if path.depth() == 0 {
        return Some("/");
    }
    FORBIDDEN_ROOTS.iter().copied().find(|f| {
        let f_path = NormPath::parse(f).expect("FORBIDDEN_ROOTS are valid paths");
        is_at_or_beneath(path, &f_path) || is_at_or_beneath(&f_path, path)
    })
}

type CompiledFs = (RuleSet, RuleSet, Vec<(Pattern, RedactRule)>);

fn compile_fs(fs: &FsSection, roots: &BTreeMap<RootName, Root>) -> Result<CompiledFs, PolicyError> {
    let bad =
        |field: &'static str| move |source: PatternError| PolicyError::Pattern { field, source };

    let mut paths = RuleSet::new();
    for entry in &fs.allow_paths {
        let rule = Rule::allow_pattern(Namespace::Path, entry).map_err(bad("allow_paths"))?;
        let pattern = Pattern::parse(Namespace::Path, entry).map_err(bad("allow_paths"))?;
        if !roots.values().any(|r| pattern_under(&pattern, &r.path)) {
            return Err(PolicyError::AllowPathOutsideRoots {
                pattern: entry.clone(),
            });
        }
        paths.push(rule);
    }
    for entry in &fs.block_paths {
        paths.push(Rule::block_pattern(Namespace::Path, entry).map_err(bad("block_paths"))?);
    }
    let mut datasets = RuleSet::new();
    for entry in &fs.allow_datasets {
        datasets
            .push(Rule::allow_pattern(Namespace::Dataset, entry).map_err(bad("allow_datasets"))?);
    }
    for entry in &fs.block_datasets {
        datasets
            .push(Rule::block_pattern(Namespace::Dataset, entry).map_err(bad("block_datasets"))?);
    }
    let mut redact = Vec::new();
    for (index, rule) in fs.redact.iter().enumerate() {
        let pattern = Pattern::parse(Namespace::Path, &rule.path)
            .map_err(|source| PolicyError::Redact { index, source })?;
        redact.push((pattern, rule.clone()));
    }
    Ok((paths, datasets, redact))
}

/// `btrfs.subvolumes`: allow patterns, each beneath a root.
fn compile_btrfs(
    entries: &[String],
    roots: &BTreeMap<RootName, Root>,
) -> Result<RuleSet, PolicyError> {
    let bad = |source: PatternError| PolicyError::BtrfsPattern { source };
    let mut rules = RuleSet::new();
    for entry in entries {
        let rule = Rule::allow_pattern(Namespace::Path, entry).map_err(bad)?;
        let pattern = Pattern::parse(Namespace::Path, entry).map_err(bad)?;
        if !roots.values().any(|r| pattern_under(&pattern, &r.path)) {
            return Err(PolicyError::BtrfsOutsideRoots {
                pattern: entry.clone(),
            });
        }
        rules.push(rule);
    }
    Ok(rules)
}

/// Whether every target `pattern` can match lies at or beneath `root`: its
/// leading segments are literals equal to the root's components. A pattern
/// that opens with a wildcard could match outside the root and fails.
fn pattern_under(pattern: &Pattern, root: &NormPath) -> bool {
    let segments = pattern.segments();
    let components = root.components();
    if segments.len() < components.len() {
        return false;
    }
    segments
        .iter()
        .zip(components)
        .all(|(s, c)| matches!(s, Segment::Literal(l) if l == c))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::guard::{Operation, Target};

    /// A policy from JSON (the same serde shape as the YAML; `serde_yaml_ng` is a
    /// server-only dependency).
    pub(crate) fn policy(v: serde_json::Value) -> Result<Policy, PolicyError> {
        let file: PolicyFile = serde_json::from_value(v).expect("shape");
        Policy::from_file(file)
    }

    pub(crate) fn base() -> serde_json::Value {
        serde_json::json!({
            "version": 1,
            "peer_uid": 991,
            "roots": {"docker": {"path": "/pool1/docker", "projects": true}},
            "fs": {
                "allow_paths": ["/pool1/docker"],
                "block_paths": ["/pool1/docker/hl-ctrl"],
                "allow_datasets": ["pool1/docker/data"],
                "block_datasets": ["pool1/docker/data/hl-ctrl"]
            }
        })
    }

    #[test]
    fn a_minimal_policy_validates() {
        let p = policy(base()).unwrap();
        assert_eq!(p.peer_uid(), 991);
        let docker = p.root(&RootName::parse("docker").unwrap()).unwrap();
        assert_eq!(docker.path.to_string(), "/pool1/docker");
        assert!(docker.projects);
        let ok = NormPath::parse("/pool1/docker/app/x").unwrap();
        assert!(
            p.path_rules()
                .evaluate_closed(Target::Path(&ok), Operation::Read)
                .is_allowed()
        );
        let blocked = NormPath::parse("/pool1/docker/hl-ctrl/x").unwrap();
        assert!(
            !p.path_rules()
                .evaluate_closed(Target::Path(&blocked), Operation::Read)
                .is_allowed()
        );
    }

    #[test]
    fn version_and_peer_uid() {
        let mut v = base();
        v["version"] = 2.into();
        assert_eq!(policy(v).unwrap_err(), PolicyError::Version { found: 2 });
        let mut v = base();
        v["peer_uid"] = 0.into();
        assert_eq!(policy(v).unwrap_err(), PolicyError::PeerUidZero);
    }

    #[test]
    fn unknown_keys_and_bad_names_fail_the_parse() {
        let mut v = base();
        v["fs"]["allow_path"] = serde_json::json!(["/x"]);
        assert!(serde_json::from_value::<PolicyFile>(v).is_err());
        let mut v = base();
        v["roots"]["Docker"] = serde_json::json!({"path": "/x"});
        assert!(serde_json::from_value::<PolicyFile>(v).is_err());
        let mut v = base();
        v["exec_into_privilege"] = false.into();
        assert!(serde_json::from_value::<PolicyFile>(v).is_err());
    }

    #[test]
    fn root_paths_must_be_normalized_absolute() {
        for bad in [
            "pool1/docker",
            "/pool1//docker",
            "/pool1/docker/",
            "/pool1/./docker",
            "/pool1/../docker",
        ] {
            let mut v = base();
            v["roots"]["docker"]["path"] = bad.into();
            assert!(
                matches!(policy(v).unwrap_err(), PolicyError::RootPath { .. }),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn forbidden_roots() {
        for bad in [
            "/",
            "/etc",
            "/etc/hlctrl",
            "/usr/local",
            "/boot",
            "/root",
            "/run",
            "/run/x",
            "/proc",
            "/sys/fs",
            "/dev",
            "/dev/shm",
        ] {
            let mut v = base();
            v["roots"]["docker"]["path"] = bad.into();
            v["fs"]["allow_paths"] = serde_json::json!([]);
            let e = policy(v).unwrap_err();
            assert!(
                matches!(e, PolicyError::RootForbidden { .. }),
                "{bad:?} gave {e:?}"
            );
        }
        for ok in ["/etcetera", "/pool1", "/srv/run", "/var/lib/docker"] {
            let mut v = base();
            v["roots"]["docker"]["path"] = ok.into();
            v["fs"]["allow_paths"] = serde_json::json!([]);
            assert!(policy(v).is_ok(), "{ok:?}");
        }
        assert_eq!(forbidden_root(&NormPath::parse("/").unwrap()), Some("/"));
        assert_eq!(
            forbidden_root(&NormPath::parse("/etc/x").unwrap()),
            Some("/etc")
        );
        assert_eq!(forbidden_root(&NormPath::parse("/pool1").unwrap()), None);
    }

    #[test]
    fn overlapping_roots() {
        let mut v = base();
        v["roots"]["data"] = serde_json::json!({"path": "/pool1/docker/data"});
        assert!(matches!(
            policy(v).unwrap_err(),
            PolicyError::RootsOverlap { .. }
        ));
        let mut v = base();
        v["roots"]["pool"] = serde_json::json!({"path": "/pool1"});
        assert!(matches!(
            policy(v).unwrap_err(),
            PolicyError::RootsOverlap { .. }
        ));
        let mut v = base();
        v["roots"]["other"] = serde_json::json!({"path": "/pool1/docker"});
        assert!(matches!(
            policy(v).unwrap_err(),
            PolicyError::RootsOverlap { .. }
        ));
        let mut v = base();
        v["roots"]["sibling"] = serde_json::json!({"path": "/pool1/dockerx"});
        assert!(policy(v).is_ok());
    }

    #[test]
    fn allow_paths_must_lie_under_a_root() {
        for bad in ["/pool3", "/pool1", "/*/docker", "/**", "/pool1/*"] {
            let mut v = base();
            v["fs"]["allow_paths"] = serde_json::json!([bad]);
            let e = policy(v).unwrap_err();
            assert!(
                matches!(e, PolicyError::AllowPathOutsideRoots { .. }),
                "{bad:?} gave {e:?}"
            );
        }
        for ok in ["/pool1/docker", "/pool1/docker/*", "/pool1/docker/**/x"] {
            let mut v = base();
            v["fs"]["allow_paths"] = serde_json::json!([ok]);
            assert!(policy(v).is_ok(), "{ok:?}");
        }
    }

    #[test]
    fn btrfs_subvolumes_is_an_optional_allow_list_beneath_the_roots() {
        // Absent: no allow-list, so every subvolume mutation is refused.
        assert!(policy(base()).unwrap().btrfs_subvolumes().is_none());
        let mut v = base();
        v["btrfs"] = serde_json::json!({"subvolumes": ["/pool1/docker/*"]});
        let p = policy(v).unwrap();
        let rules = p.btrfs_subvolumes().unwrap();
        // An entry is a subtree, as `fs.allow_paths` entries are.
        for ok in ["/pool1/docker/web", "/pool1/docker/web/data"] {
            let ok = NormPath::parse(ok).unwrap();
            assert!(
                rules
                    .evaluate_closed(Target::Path(&ok), Operation::Destroy)
                    .is_allowed()
            );
        }
        let root = NormPath::parse("/pool1/docker").unwrap();
        assert!(
            !rules
                .evaluate_closed(Target::Path(&root), Operation::Destroy)
                .is_allowed()
        );
        for bad in ["/pool3/x", "/**"] {
            let mut v = base();
            v["btrfs"] = serde_json::json!({"subvolumes": [bad]});
            assert!(
                matches!(
                    policy(v).unwrap_err(),
                    PolicyError::BtrfsOutsideRoots { .. }
                ),
                "{bad:?}"
            );
        }
        let mut v = base();
        v["btrfs"] = serde_json::json!({"subvolumes": ["/pool1/docker/*.env"]});
        assert!(matches!(
            policy(v).unwrap_err(),
            PolicyError::BtrfsPattern { .. }
        ));
        let mut v = base();
        v["btrfs"] = serde_json::json!({"subvolume": []});
        assert!(
            serde_json::from_value::<PolicyFile>(v).is_err(),
            "unknown key"
        );
    }

    #[test]
    fn patterns_use_the_guard_grammar() {
        let mut v = base();
        v["fs"]["allow_paths"] = serde_json::json!(["/pool1/docker/*.env"]);
        assert!(matches!(
            policy(v).unwrap_err(),
            PolicyError::Pattern {
                field: "allow_paths",
                ..
            }
        ));
        let mut v = base();
        v["fs"]["block_paths"] = serde_json::json!(["/pool1/docker/**/*.env"]);
        assert!(policy(v).is_ok());
        let mut v = base();
        v["fs"]["block_datasets"] = serde_json::json!(["pool1/a@b"]);
        assert!(matches!(
            policy(v).unwrap_err(),
            PolicyError::Pattern {
                field: "block_datasets",
                ..
            }
        ));
        let mut v = base();
        v["fs"]["redact"] = serde_json::json!([{"path": "/pool1/docker/*/config.xml"}]);
        let p = policy(v).unwrap();
        assert_eq!(p.redact().len(), 1);
        // `redacts` matches as the controller does: the file exactly, any case.
        let at = |s: &str| p.redacts(&NormPath::parse(s).unwrap());
        assert!(at("/pool1/docker/app/config.xml"));
        assert!(at("/pool1/docker/app/CONFIG.XML"));
        assert!(!at("/pool1/docker/app/other.xml"));
        assert!(!at("/pool1/docker/app/config.xml/x"));
        // A snapshot's copy is redacted as its live file, above the root too.
        assert!(at("/pool1/docker/.zfs/snapshot/s/app/config.xml"));
        assert!(at("/.zfs/snapshot/s/pool1/docker/app/config.xml"));
        assert!(at("/pool1/.snapshots/3/snapshot/docker/app/config.xml"));
        assert!(!at("/.zfs/snapshot/s/pool1/docker/app/other.xml"));
        let mut v = base();
        v["fs"]["redact"] = serde_json::json!([{"path": "relative"}]);
        assert!(matches!(
            policy(v).unwrap_err(),
            PolicyError::Redact { index: 0, .. }
        ));
    }

    #[test]
    fn no_fs_section_allows_nothing() {
        let mut v = base();
        v.as_object_mut().unwrap().remove("fs");
        let p = policy(v).unwrap();
        let path = NormPath::parse("/pool1/docker/app").unwrap();
        assert!(
            !p.path_rules()
                .evaluate_closed(Target::Path(&path), Operation::Read)
                .is_allowed()
        );
    }

    /// The retired keys load, whatever they hold, each with one warning;
    /// they configure nothing and are not served back.
    #[test]
    fn retired_keys_load_with_warnings() {
        let mut v = base();
        v["exec_into_privileged"] = false.into();
        v["bind"] = serde_json::json!({
            "allow": ["/pool1/media"],
            "classes": ["gpu"],
            "profiles": {"backup": {"sources": ["/pool1/**"], "contains_secrets": true}},
            "grants": {"app/web": ["backup"]},
            "write_proxies": ["app"]
        });
        v["compose"] = serde_json::json!({
            "grants": {"app/web": {"privileged": true, "networks": ["lan"]}},
            "networks": ["net-traefik"],
            "pull_budget_secs": 60
        });
        let p = policy(v).unwrap();
        let keys: Vec<&str> = p.warnings().iter().map(|w| w.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "exec_into_privileged",
                "bind",
                "compose.grants",
                "compose.networks"
            ]
        );
        for w in p.warnings() {
            assert!(w.message.contains("retired and ignored"), "{w}");
            assert!(w.message.contains("tenant"), "{w}");
        }
        assert_eq!(
            p.compose().pull_budget(),
            std::time::Duration::from_secs(60)
        );
        let served = serde_json::to_value(p.file()).unwrap();
        assert!(served.get("bind").is_none());
        assert!(served.get("exec_into_privileged").is_none());
        assert_eq!(
            served["compose"],
            serde_json::json!({"pull_budget_secs": 60})
        );
        assert!(policy(base()).unwrap().warnings().is_empty());
    }

    /// A key that never existed, beside or inside a retired one's section,
    /// still fails the load.
    #[test]
    fn a_still_unknown_key_fails_the_load() {
        for (key, value) in [
            ("binds", serde_json::json!({})),
            ("exec_privileged", serde_json::json!(true)),
        ] {
            let mut v = base();
            v[key] = value;
            assert!(serde_json::from_value::<PolicyFile>(v).is_err(), "{key}");
        }
        let mut v = base();
        v["compose"] = serde_json::json!({"grant": {}});
        assert!(serde_json::from_value::<PolicyFile>(v).is_err());
    }

    #[test]
    fn docker_state_paths() {
        let p = |s| NormPath::parse(s).unwrap();
        for ok in [
            "/pool1/docker/system/image",
            "/pool1/docker/system/image/zfs/layerdb",
            "/var/lib/docker/system/containers/abc/abc-json.log",
            "/x/Docker/SYSTEM/containers",
        ] {
            assert!(is_docker_state_path(&p(ok)), "{ok}");
        }
        for no in [
            "/pool1/docker/system",
            "/pool1/docker/system/volumes",
            "/pool1/docker/system/overlay2/x",
            "/pool1/docker/system/buildkit",
            "/pool1/docker/system/Image",
            "/pool1/docker/system/image/docker/system/volumes",
            "/var/lib/docker/containers",
            "/pool1/media",
        ] {
            assert!(!is_docker_state_path(&p(no)), "{no}");
        }
    }

    #[test]
    fn the_pull_budget_defaults_and_is_bounded() {
        use std::time::Duration;
        // Absent: fifteen minutes, and nothing serialized.
        let p = policy(base()).unwrap();
        assert_eq!(p.compose().pull_budget(), Duration::from_secs(15 * 60));
        assert_eq!(DEFAULT_PULL_BUDGET, Duration::from_secs(900));
        let v = serde_json::to_value(p.file()).unwrap();
        assert!(v.get("compose").is_none());
        // A budget alone is a section: it is kept and serialized.
        for (secs, want) in [(1u64, 1u64), (1800, 1800), (MAX_PULL_BUDGET_SECS, 7200)] {
            let p = with_compose(serde_json::json!({"pull_budget_secs": secs})).unwrap();
            assert_eq!(p.compose().pull_budget(), Duration::from_secs(want));
            let v = serde_json::to_value(p.file()).unwrap();
            assert_eq!(v["compose"]["pull_budget_secs"], secs);
        }
        // Zero and anything above the maximum fail the load.
        for secs in [0u64, MAX_PULL_BUDGET_SECS + 1, u64::MAX] {
            let e = with_compose(serde_json::json!({"pull_budget_secs": secs})).unwrap_err();
            assert!(
                matches!(e, PolicyError::PullBudget { value } if value == secs),
                "{secs}: {e:?}"
            );
            assert!(e.to_string().contains("pull_budget_secs"), "{e}");
        }
        // Negative, fractional, a duration string and a bool are not an
        // integer count of seconds.
        for bad in [
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!("15m"),
            serde_json::json!("900"),
            serde_json::json!(true),
        ] {
            let mut v = base();
            v["compose"] = serde_json::json!({"pull_budget_secs": bad});
            assert!(serde_json::from_value::<PolicyFile>(v).is_err(), "{bad}");
        }
    }

    fn with_compose(compose: serde_json::Value) -> Result<Policy, PolicyError> {
        let mut v = base();
        v["compose"] = compose;
        policy(v)
    }

    #[test]
    fn host_path_entries() {
        assert_eq!(
            HostPathEntry::parse("/**").unwrap(),
            HostPathEntry::Subtree(NormPath::parse("/").unwrap())
        );
        assert!(
            HostPathEntry::parse("/dev/dri/**")
                .unwrap()
                .matches(&NormPath::parse("/dev/dri/renderD128").unwrap())
        );
        for bad in ["dev", "/dev/", "/dev//x", "/dev/../x", "/dev/**/x", "//**"] {
            assert!(HostPathEntry::parse(bad).is_err(), "{bad:?}");
        }
    }

    /// 32 zero bytes, base64.
    const KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    fn with_update(update: serde_json::Value) -> Result<Policy, PolicyError> {
        let mut v = base();
        v["update"] = update;
        policy(v)
    }

    #[test]
    fn the_update_section_is_optional_and_validated() {
        assert!(policy(base()).unwrap().update().is_none());
        let p = with_update(serde_json::json!({
            "registry_url": "https://git.example.org/api/packages/example-org/generic",
            "public_key": KEY,
        }))
        .unwrap();
        let u = p.update().unwrap();
        assert_eq!(
            u.registry_url(),
            "https://git.example.org/api/packages/example-org/generic"
        );
        assert_eq!(u.public_key(), &[0; 32]);
        assert_eq!(u.channel(), schema::UpdateChannel::Release);
        // A port, and an explicit channel.
        with_update(serde_json::json!({
            "registry_url": "https://git.example.test:8443/api/packages/o/generic",
            "public_key": KEY,
            "channel": "release",
        }))
        .unwrap();
    }

    #[test]
    fn the_registry_url_must_be_a_plain_https_url() {
        for bad in [
            "http://git.example.test/api/packages/o/generic",
            "ftp://git.example.test/x",
            "git.example.test/x",
            "https://",
            "https:///x",
            "https://git.example.test/api/packages/o/generic/",
            "https://git.example.test/",
            "https://user:pw@git.example.test/x",
            "https://user@git.example.test/x",
            "https://git.example.test/x?y=1",
            "https://git.example.test/x#y",
            "https://git.example.test/x%2e",
            "https://git.example.test/a b",
            "https://git.example.test/a//b",
            "https://git.example.test/a/../b",
            "https://git.example.test/a/./b",
            "https://git.example.test:/x",
            "https://git.example.test:44a/x",
            "https://-git.example.test/x",
            "https://git..example.test/x",
            "https://git_example.test/x",
            "HTTPS://git.example.test/x",
            "https://git.example.test/x\n",
        ] {
            let e = with_update(serde_json::json!({"registry_url": bad, "public_key": KEY}))
                .unwrap_err();
            assert!(
                matches!(
                    e,
                    PolicyError::Update {
                        field: "registry_url",
                        ..
                    }
                ),
                "{bad:?}: {e}"
            );
        }
        let long = format!("https://git.example.test/{}", "a".repeat(600));
        assert!(matches!(
            with_update(serde_json::json!({"registry_url": long, "public_key": KEY})),
            Err(PolicyError::Update {
                field: "registry_url",
                ..
            })
        ));
    }

    #[test]
    fn the_public_key_must_be_32_raw_bytes_of_standard_base64() {
        use base64::Engine as _;
        let b64 = |n: usize| base64::engine::general_purpose::STANDARD.encode(vec![1u8; n]);
        for bad in [
            b64(31),
            b64(33),
            b64(64),
            String::new(),
            "not base64!".into(),
            // URL-safe alphabet and unpadded forms are refused.
            KEY.trim_end_matches('=').to_string(),
            base64::engine::general_purpose::URL_SAFE.encode([0xfb; 32]),
            // A PEM or DER SubjectPublicKeyInfo is not the raw key.
            "MCowBQYDK2VwAyEA1CtOuIo/D/Sq3B73w7v+MuXJsE8D+gx0pqlz5D4fMjY=".into(),
        ] {
            let e = with_update(serde_json::json!({
                "registry_url": "https://git.example.test/x",
                "public_key": bad,
            }))
            .unwrap_err();
            assert!(
                matches!(
                    e,
                    PolicyError::Update {
                        field: "public_key",
                        ..
                    }
                ),
                "{bad:?}: {e}"
            );
        }
    }

    #[test]
    fn the_update_section_refuses_unknown_keys_and_channels() {
        for bad in [
            serde_json::json!({"registry_url": "https://g/x", "public_key": KEY, "url": "x"}),
            serde_json::json!({"registry_url": "https://g/x", "public_key": KEY, "channel": "dev"}),
            serde_json::json!({"registry_url": "https://g/x"}),
            serde_json::json!({"public_key": KEY}),
        ] {
            let mut v = base();
            v["update"] = bad.clone();
            assert!(
                serde_json::from_value::<PolicyFile>(v).is_err(),
                "{bad} should not parse"
            );
        }
    }

    #[test]
    fn policy_get_never_carries_the_update_section() {
        let p = with_update(serde_json::json!({
            "registry_url": "https://git.example.test/x",
            "public_key": KEY,
        }))
        .unwrap();
        let get = crate::proto::ops::PolicyGetResult {
            digest: "sha256:00".into(),
            peer_uid: p.peer_uid(),
            roots: p.file().roots.clone(),
            fs: p.file().fs.clone(),
            compose: p.file().compose.clone(),
        };
        let file = get.to_file();
        assert!(file.update.is_none());
        assert!(
            !serde_json::to_value(&file)
                .unwrap()
                .as_object()
                .unwrap()
                .contains_key("update")
        );
        assert!(Policy::from_file(file).unwrap().update().is_none());
    }

    #[test]
    fn the_sanoid_section_is_optional_and_names_a_sanoid_conf() {
        assert!(policy(base()).unwrap().sanoid().is_none());
        let mut v = base();
        v["sanoid"] = serde_json::json!({"config": "/etc/sanoid/sanoid.conf"});
        let p = policy(v).unwrap();
        assert_eq!(p.sanoid().unwrap().dir().to_string(), "/etc/sanoid");
        for bad in [
            "sanoid.conf",
            "/etc/sanoid/other.conf",
            "/etc/sanoid/",
            "/etc/../sanoid/sanoid.conf",
            "/etc//sanoid/sanoid.conf",
            "/sanoid.conf",
        ] {
            let mut v = base();
            v["sanoid"] = serde_json::json!({"config": bad});
            assert!(
                matches!(policy(v), Err(PolicyError::Sanoid { .. })),
                "{bad} should be refused"
            );
        }
        let mut v = base();
        v["sanoid"] = serde_json::json!({"config": "/etc/sanoid/sanoid.conf", "extra": 1});
        assert!(serde_json::from_value::<PolicyFile>(v).is_err());
    }

    #[test]
    fn policy_get_never_carries_the_sanoid_section() {
        let mut v = base();
        v["sanoid"] = serde_json::json!({"config": "/etc/sanoid/sanoid.conf"});
        let p = policy(v).unwrap();
        let get = crate::proto::ops::PolicyGetResult {
            digest: "sha256:00".into(),
            peer_uid: p.peer_uid(),
            roots: p.file().roots.clone(),
            fs: p.file().fs.clone(),
            compose: p.file().compose.clone(),
        };
        assert!(get.to_file().sanoid.is_none());
    }

    #[test]
    fn the_pre_snapshot_ttl_defaults_and_is_overridable() {
        assert_eq!(
            policy(base()).unwrap().pre_snapshot_ttl().as_str(),
            DEFAULT_PRE_SNAPSHOT_TTL
        );
        let mut v = base();
        v["snapshots"] = serde_json::json!({});
        assert_eq!(
            policy(v).unwrap().pre_snapshot_ttl().as_str(),
            DEFAULT_PRE_SNAPSHOT_TTL
        );
        for good in ["30d", "2w", "36h", "1y", "999999s"] {
            let mut v = base();
            v["snapshots"] = serde_json::json!({"pre_ttl": good});
            assert_eq!(policy(v).unwrap().pre_snapshot_ttl().as_str(), good);
        }
    }

    #[test]
    fn a_bad_pre_snapshot_ttl_fails_the_load() {
        for bad in [
            "", "never", "14", "d", "0d", "014d", "14D", "14 d", " 14d", "14d ", "1d2h", "-1d",
            "14days", "1000000d", "١٤d", "14d\n",
        ] {
            let mut v = base();
            v["snapshots"] = serde_json::json!({"pre_ttl": bad});
            let e = policy(v).unwrap_err();
            assert!(
                matches!(&e, PolicyError::PreTtl { value, .. } if value == bad),
                "{bad:?}: {e}"
            );
        }
    }

    #[test]
    fn the_snapshots_section_refuses_unknown_keys_and_stays_off_the_wire() {
        let mut v = base();
        v["snapshots"] = serde_json::json!({"pre_ttl": "7d", "ttl": "7d"});
        assert!(serde_json::from_value::<PolicyFile>(v).is_err());
        let mut v = base();
        v["snapshots"] = serde_json::json!({"pre_ttl": "7d"});
        let p = policy(v).unwrap();
        let get = crate::proto::ops::PolicyGetResult {
            digest: "sha256:00".into(),
            peer_uid: p.peer_uid(),
            roots: p.file().roots.clone(),
            fs: p.file().fs.clone(),
            compose: p.file().compose.clone(),
        };
        assert!(get.to_file().snapshots.is_none());
    }
}
