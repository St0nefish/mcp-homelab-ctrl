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

use std::collections::{BTreeMap, BTreeSet};

use crate::guard::{Namespace, Pattern, PatternError, Rule, RuleSet, Segment};
use crate::path::NormPath;
use crate::proto::types::{NameError, ProfileName, ProjectName, RootName, ServiceName};
use classes::BindClass;
use schema::{BindSection, CapGrant, ComposeSection, FsSection, GrantKey, PolicyFile, RedactRule};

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
    #[error("bind.allow entry {entry:?} {rule}")]
    BindAllow { entry: String, rule: &'static str },
    #[error("bind.allow entry {entry} is forbidden: it equals, contains or lies under {forbidden}")]
    BindAllowForbidden {
        entry: String,
        forbidden: &'static str,
    },
    #[error("bind.profiles.{profile}.{field} entry {entry:?} {rule}")]
    HostPath {
        profile: ProfileName,
        field: &'static str,
        entry: String,
        rule: &'static str,
    },
    #[error("bind.{location}: profile {name} is not defined")]
    UndefinedProfile { location: String, name: ProfileName },
    /// A `contains_secrets` profile in `global_profiles`, or granted to a
    /// bare project.
    #[error("bind: contains_secrets profile {name} {rule}")]
    ContainsSecrets {
        name: ProfileName,
        rule: &'static str,
    },
    /// A `docker_state` profile without `read_only`, with `devices`, with
    /// `contains_secrets`, with a source outside docker's image or container
    /// state, in `global_profiles`, or granted to a bare project.
    #[error("bind: docker_state profile {name} {rule}")]
    DockerState {
        name: ProfileName,
        rule: &'static str,
    },
    #[error("bind.classes: {name:?} is not a bind class (known: gpu, host-logs, host-metrics)")]
    UnknownClass { name: String },
    /// `compose.pull_budget_secs` is zero or above [`MAX_PULL_BUDGET_SECS`].
    #[error("compose.pull_budget_secs {value}: must be from 1 to {MAX_PULL_BUDGET_SECS} (seconds)")]
    PullBudget { value: u64 },
    /// A `compose.grants` entry: a bare-project key, or an allowance that is
    /// not well formed (`field` names it).
    #[error("compose.grants[{key}]{field}: {rule}")]
    ComposeGrant {
        key: GrantKey,
        /// `""` for the key itself, else `.<field>` or `.<field> entry "<v>"`.
        field: String,
        rule: &'static str,
    },
    /// A `compose.networks` entry that is not a docker network name, is
    /// listed twice, or is one of the reserved names (`host`, `none`,
    /// `default`).
    #[error("compose.networks entry {entry:?}: {rule}")]
    ComposeNetwork { entry: String, rule: &'static str },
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

/// A bind profile, validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub devices: Vec<HostPathEntry>,
    pub sources: Vec<HostPathEntry>,
    pub read_only: bool,
    /// What it admits may contain `secrets/` directories and other projects'
    /// directories. Read-only or read-write as `read_only` says; never
    /// global, granted only to `project/service`.
    pub contains_secrets: bool,
    /// Its sources are docker's image or container state
    /// ([`is_docker_state_path`]), mountable read-only despite the
    /// `docker_system` floor. Always `read_only`, no devices, never global,
    /// granted only to `project/service`.
    pub docker_state: bool,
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

/// The `bind` section, validated (§10.3). Enforcement is the compose
/// segment's; this is the parsed, checked form it reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bind {
    pub allow: Vec<NormPath>,
    pub global_profiles: Vec<ProfileName>,
    pub profiles: BTreeMap<ProfileName, Profile>,
    pub grants: BTreeMap<GrantKey, Vec<ProfileName>>,
    /// Enabled bind classes, sorted, no duplicates.
    pub classes: Vec<BindClass>,
    /// The vetted socket proxies allowed a write tier.
    pub write_proxies: Vec<GrantKey>,
}

impl Bind {
    /// Whether `project`'s `service` is opted in to a write-tier socket proxy.
    pub fn write_proxy_allowed(&self, project: &ProjectName, service: &ServiceName) -> bool {
        self.write_proxies.iter().any(|k| match k {
            GrantKey::Project(p) => p == project,
            GrantKey::Service(p, s) => p == project && s == service,
        })
    }
}

/// The `compose` section, validated (§10.10): every key names a
/// `project/service`, every capability is a known name, every image and
/// group is well formed. Enforcement is the compose segment's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Compose {
    grants: BTreeMap<(ProjectName, ServiceName), CapGrant>,
    pull_budget: Option<std::time::Duration>,
    networks: BTreeSet<String>,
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

    /// The grant for exactly this `project/service`, if any. Nothing else
    /// applies to a service: there is no project-wide or global grant.
    pub fn grant(&self, project: &ProjectName, service: &ServiceName) -> Option<&CapGrant> {
        self.grants.get(&(project.clone(), service.clone()))
    }

    /// `compose.networks`: the existing networks, by docker name, every
    /// service on the node may attach to, admitted as a grant's `networks`
    /// entry admits one. Never `host`, `none` or `default`.
    pub fn networks(&self) -> &BTreeSet<String> {
        &self.networks
    }
}

/// The longest pinned `image` a grant may name.
const GRANT_IMAGE_MAX: usize = 512;

fn validate_compose(compose: &ComposeSection) -> Result<Compose, PolicyError> {
    let pull_budget = compose
        .pull_budget_secs
        .map(|secs| match secs {
            1..=MAX_PULL_BUDGET_SECS => Ok(std::time::Duration::from_secs(secs)),
            value => Err(PolicyError::PullBudget { value }),
        })
        .transpose()?;
    let mut grants = BTreeMap::new();
    for (key, g) in &compose.grants {
        let refuse = |field: String, rule| PolicyError::ComposeGrant {
            key: key.clone(),
            field,
            rule,
        };
        let GrantKey::Service(project, service) = key else {
            return Err(refuse(
                String::new(),
                "a compose grant names one project/service, never a whole project",
            ));
        };
        if let Some(image) = &g.image
            && (image.is_empty()
                || image.len() > GRANT_IMAGE_MAX
                || image.starts_with('-')
                || image
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == '$'))
        {
            return Err(refuse(
                ".image".into(),
                "must be 1 to 512 bytes with no whitespace, control character or `$`, not starting with `-`",
            ));
        }
        for cap in &g.cap_add {
            if cap == "ALL" {
                return Err(refuse(
                    format!(".cap_add entry {cap:?}"),
                    "is every capability: grant privileged instead",
                ));
            }
            if !caps::CAPABILITIES.contains(&cap.as_str()) {
                return Err(refuse(
                    format!(".cap_add entry {cap:?}"),
                    "is not a capability name (upper case, without CAP_, e.g. NET_ADMIN)",
                ));
            }
        }
        for group in &g.group_add {
            let ok = !group.is_empty()
                && group.len() <= 32
                && !group.starts_with('-')
                && group
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
            if !ok {
                return Err(refuse(
                    format!(".group_add entry {group:?}"),
                    "must be a group name or id: 1 to 32 of [A-Za-z0-9_.-], not starting with `-`",
                ));
            }
        }
        let mut seen = BTreeSet::new();
        for device in &g.devices {
            let field = format!(".devices entry {device:?}");
            if device.starts_with('/') {
                return Err(refuse(
                    field,
                    "is a host path: a host device node is a bind.profiles.<name>.devices entry \
                     granted in bind.grants",
                ));
            }
            if !is_cdi_name(device) {
                return Err(refuse(
                    field,
                    "must be an exact CDI device name vendor.com/class=name (e.g. nvidia.com/gpu=0), \
                     at most 255 bytes, no wildcard",
                ));
            }
            if !seen.insert(device) {
                return Err(refuse(field, "is listed twice"));
            }
        }
        let mut seen = BTreeSet::new();
        for volume in &g.volumes {
            let field = format!(".volumes entry {volume:?}");
            if !crate::proto::types::is_docker_object_name(volume) {
                return Err(refuse(
                    field,
                    "must be a docker volume name: 1 to 255 of [A-Za-z0-9_.-], starting with a \
                     letter or digit, no wildcard",
                ));
            }
            if !seen.insert(volume) {
                return Err(refuse(field, "is listed twice"));
            }
        }
        let mut seen = BTreeSet::new();
        for network in &g.networks {
            let field = format!(".networks entry {network:?}");
            if !crate::proto::types::is_docker_object_name(network) {
                return Err(refuse(
                    field,
                    "must be a docker network name: 1 to 255 of [A-Za-z0-9_.-], starting with a \
                     letter or digit, no wildcard",
                ));
            }
            if !seen.insert(network) {
                return Err(refuse(field, "is listed twice"));
            }
        }
        grants.insert((project.clone(), service.clone()), g.clone());
    }
    let mut networks = BTreeSet::new();
    for network in &compose.networks {
        let refuse = |rule| PolicyError::ComposeNetwork {
            entry: network.clone(),
            rule,
        };
        if !crate::proto::types::is_docker_object_name(network) {
            return Err(refuse(
                "must be a docker network name: 1 to 255 of [A-Za-z0-9_.-], starting with a \
                 letter or digit, no wildcard",
            ));
        }
        match network.as_str() {
            "host" => {
                return Err(refuse(
                    "is host networking, not an attachment: grant capability host_network \
                     to the one service instead",
                ));
            }
            "none" => return Err(refuse("is no networking, which needs no allowance")),
            "default" => {
                return Err(refuse(
                    "is a compose network key, not a docker name: a project's own default \
                     network is <project>_default and needs no allowance",
                ));
            }
            _ => {}
        }
        if !networks.insert(network.clone()) {
            return Err(refuse("is listed twice"));
        }
    }
    Ok(Compose {
        grants,
        pull_budget,
        networks,
    })
}

/// The longest CDI device name a grant may list.
const CDI_NAME_MAX: usize = 255;

/// Whether `s` is a fully qualified CDI device name, `vendor/class=name`:
/// the vendor of `[A-Za-z0-9_.-]` and the class of `[A-Za-z0-9_-]`, each
/// starting with a letter; the name of `[A-Za-z0-9_.:-]`, starting with a
/// letter or digit; each ending with a letter or digit. No wildcard is
/// representable.
fn is_cdi_name(s: &str) -> bool {
    fn part(p: &str, extra: &[u8], first_letter: bool) -> bool {
        let b = p.as_bytes();
        let (Some(&first), Some(&last)) = (b.first(), b.last()) else {
            return false;
        };
        (if first_letter {
            first.is_ascii_alphabetic()
        } else {
            first.is_ascii_alphanumeric()
        }) && last.is_ascii_alphanumeric()
            && b.iter()
                .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
    }
    let Some((vendor, rest)) = s.split_once('/') else {
        return false;
    };
    let Some((class, name)) = rest.split_once('=') else {
        return false;
    };
    s.len() <= CDI_NAME_MAX
        && part(vendor, b"_.-", true)
        && part(class, b"_-", true)
        && part(name, b"_.:-", false)
}

/// A validated policy.
#[derive(Debug, Clone)]
pub struct Policy {
    file: PolicyFile,
    roots: BTreeMap<RootName, Root>,
    path_rules: RuleSet,
    dataset_rules: RuleSet,
    redact: Vec<(Pattern, RedactRule)>,
    bind: Bind,
    compose: Compose,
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

        let bind = validate_bind(&file.bind)?;
        let compose = validate_compose(&file.compose)?;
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
            bind,
            compose,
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

    pub fn exec_into_privileged(&self) -> bool {
        self.file.exec_into_privileged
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
    /// masked, never as it is. Matched as the controller matches it
    /// (`PathGuard::redaction_for`), case-insensitively.
    pub fn redacts(&self, abs: &NormPath) -> bool {
        self.redact.iter().any(|(pattern, _)| {
            pattern.matches(
                crate::guard::Target::Path(abs),
                crate::guard::CaseFold::Insensitive,
            )
        })
    }

    pub fn bind(&self) -> &Bind {
        &self.bind
    }

    /// The `compose` section's grants (§10.10).
    pub fn compose(&self) -> &Compose {
        &self.compose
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

fn validate_bind(bind: &BindSection) -> Result<Bind, PolicyError> {
    let mut allow = Vec::new();
    for entry in &bind.allow {
        let path = normalized_abs(entry).map_err(|rule| PolicyError::BindAllow {
            entry: entry.clone(),
            rule,
        })?;
        if let Some(forbidden) = forbidden_root(&path) {
            return Err(PolicyError::BindAllowForbidden {
                entry: entry.clone(),
                forbidden,
            });
        }
        allow.push(path);
    }

    let mut profiles = BTreeMap::new();
    for (name, profile) in &bind.profiles {
        let parse = |field: &'static str, entries: &[String]| {
            entries
                .iter()
                .map(|e| {
                    HostPathEntry::parse(e).map_err(|rule| PolicyError::HostPath {
                        profile: name.clone(),
                        field,
                        entry: e.clone(),
                        rule,
                    })
                })
                .collect::<Result<Vec<_>, _>>()
        };
        let devices = parse("devices", &profile.devices)?;
        let dev = NormPath::parse("/dev").expect("valid");
        for (entry, raw) in devices.iter().zip(&profile.devices) {
            if !is_at_or_beneath(entry.path(), &dev)
                || entry.path().depth() == 1 && matches!(entry, HostPathEntry::Exact(_))
            {
                return Err(PolicyError::HostPath {
                    profile: name.clone(),
                    field: "devices",
                    entry: raw.clone(),
                    rule: "must be under /dev",
                });
            }
        }
        let sources = parse("sources", &profile.sources)?;
        if profile.docker_state {
            let refuse = |rule| PolicyError::DockerState {
                name: name.clone(),
                rule,
            };
            if !profile.read_only {
                return Err(refuse("must also set read_only = true"));
            }
            if !devices.is_empty() {
                return Err(refuse("may not have devices"));
            }
            if profile.contains_secrets {
                return Err(refuse("may not also set contains_secrets"));
            }
            if !sources.iter().all(|e| is_docker_state_path(e.path())) {
                return Err(refuse(
                    "sources must each lie beneath .../docker/system/image or .../docker/system/containers",
                ));
            }
        }
        profiles.insert(
            name.clone(),
            Profile {
                devices,
                sources,
                read_only: profile.read_only,
                contains_secrets: profile.contains_secrets,
                docker_state: profile.docker_state,
            },
        );
    }

    for name in &bind.global_profiles {
        let Some(p) = profiles.get(name) else {
            return Err(PolicyError::UndefinedProfile {
                location: "global_profiles".to_string(),
                name: name.clone(),
            });
        };
        if p.contains_secrets {
            return Err(PolicyError::ContainsSecrets {
                name: name.clone(),
                rule: "may not be in global_profiles",
            });
        }
        if p.docker_state {
            return Err(PolicyError::DockerState {
                name: name.clone(),
                rule: "may not be in global_profiles",
            });
        }
    }
    for (key, names) in &bind.grants {
        for name in names {
            let Some(p) = profiles.get(name) else {
                return Err(PolicyError::UndefinedProfile {
                    location: format!("grants[{key:?}]"),
                    name: name.clone(),
                });
            };
            if p.contains_secrets && matches!(key, GrantKey::Project(_)) {
                return Err(PolicyError::ContainsSecrets {
                    name: name.clone(),
                    rule: "may be granted only to a project/service key",
                });
            }
            if p.docker_state && matches!(key, GrantKey::Project(_)) {
                return Err(PolicyError::DockerState {
                    name: name.clone(),
                    rule: "may be granted only to a project/service key",
                });
            }
        }
    }

    let mut classes = Vec::new();
    for name in &bind.classes {
        classes.push(
            BindClass::parse(name)
                .ok_or_else(|| PolicyError::UnknownClass { name: name.clone() })?,
        );
    }
    classes.sort();
    classes.dedup();

    Ok(Bind {
        allow,
        global_profiles: bind.global_profiles.clone(),
        profiles,
        grants: bind.grants.clone(),
        classes,
        write_proxies: bind.write_proxies.clone(),
    })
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
        assert!(p.exec_into_privileged());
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

    fn with_bind(bind: serde_json::Value) -> Result<Policy, PolicyError> {
        let mut v = base();
        v["bind"] = bind;
        policy(v)
    }

    #[test]
    fn bind_section_validates() {
        let p = with_bind(serde_json::json!({
            "allow": ["/pool1", "/pool3"],
            "global_profiles": ["hw-transcode"],
            "profiles": {
                "hw-transcode": {"devices": ["/dev/dri", "/dev/kfd/**"]},
                "host-metrics": {"sources": ["/", "/proc", "/sys/**", "/var/lib/docker"], "read_only": true}
            },
            "grants": {"monitoring": ["host-metrics"], "scrutiny/scrutiny": ["hw-transcode"]}
        }))
        .unwrap();
        let b = p.bind();
        assert_eq!(b.allow.len(), 2);
        let metrics = &b.profiles[&ProfileName::parse("host-metrics").unwrap()];
        assert!(metrics.read_only);
        assert!(metrics.sources[0].matches(&NormPath::parse("/").unwrap()));
        assert!(!metrics.sources[0].matches(&NormPath::parse("/x").unwrap()));
        assert!(metrics.sources[2].matches(&NormPath::parse("/sys/class").unwrap()));
        assert!(metrics.sources[2].matches(&NormPath::parse("/sys").unwrap()));
        assert!(!metrics.sources[1].matches(&NormPath::parse("/proc/1").unwrap()));
        assert_eq!(b.grants.len(), 2);
    }

    #[test]
    fn contains_secrets_profiles() {
        let backup = |read_only: bool| {
            serde_json::json!({
                "sources": ["/pool1", "/pool4", "/pool3"],
                "read_only": read_only,
                "contains_secrets": true
            })
        };
        let p = with_bind(serde_json::json!({
            "profiles": {"backup": backup(true)},
            "grants": {"kopia/kopia": ["backup"]}
        }))
        .unwrap();
        assert!(p.bind().profiles[&ProfileName::parse("backup").unwrap()].contains_secrets);
        // Read-write is accepted, granted to a project/service.
        let p = with_bind(serde_json::json!({
            "profiles": {"backup": backup(false)},
            "grants": {"kopia/kopia": ["backup"]}
        }))
        .unwrap();
        let rw = &p.bind().profiles[&ProfileName::parse("backup").unwrap()];
        assert!(rw.contains_secrets && !rw.read_only);
        // So is one that omits read_only.
        let p = with_bind(serde_json::json!({
            "profiles": {"backup": {"sources": ["/pool1"], "contains_secrets": true}},
            "grants": {"kopia/kopia": ["backup"]}
        }))
        .unwrap();
        assert!(!p.bind().profiles[&ProfileName::parse("backup").unwrap()].read_only);
        let refused = [
            // Global, read-only or not.
            serde_json::json!({
                "global_profiles": ["backup"],
                "profiles": {"backup": backup(false)}
            }),
            // Granted to a bare project, read-only or not.
            serde_json::json!({
                "profiles": {"backup": backup(false)},
                "grants": {"kopia": ["backup"]}
            }),
            // Global.
            serde_json::json!({
                "global_profiles": ["backup"],
                "profiles": {"backup": backup(true)}
            }),
            // Granted to a bare project.
            serde_json::json!({
                "profiles": {"backup": backup(true)},
                "grants": {"kopia": ["backup"]}
            }),
        ];
        for b in refused {
            let e = with_bind(b.clone()).unwrap_err();
            assert!(
                matches!(e, PolicyError::ContainsSecrets { .. }),
                "{b}: {e:?}"
            );
        }
    }

    #[test]
    fn bind_refusals() {
        let e = with_bind(serde_json::json!({"global_profiles": ["nope"]})).unwrap_err();
        assert!(matches!(e, PolicyError::UndefinedProfile { .. }), "{e:?}");
        let e = with_bind(serde_json::json!({"grants": {"app": ["nope"]}})).unwrap_err();
        assert!(matches!(e, PolicyError::UndefinedProfile { .. }), "{e:?}");
        let e = with_bind(serde_json::json!({"allow": ["/etc"]})).unwrap_err();
        assert!(matches!(e, PolicyError::BindAllowForbidden { .. }), "{e:?}");
        let e = with_bind(serde_json::json!({"allow": ["/"]})).unwrap_err();
        assert!(matches!(e, PolicyError::BindAllowForbidden { .. }), "{e:?}");
        let e = with_bind(serde_json::json!({"allow": ["pool1"]})).unwrap_err();
        assert!(matches!(e, PolicyError::BindAllow { .. }), "{e:?}");
        let e =
            with_bind(serde_json::json!({"profiles": {"p": {"devices": ["/sys/x"]}}})).unwrap_err();
        assert!(
            matches!(
                e,
                PolicyError::HostPath {
                    field: "devices",
                    ..
                }
            ),
            "{e:?}"
        );
        let e =
            with_bind(serde_json::json!({"profiles": {"p": {"devices": ["/dev"]}}})).unwrap_err();
        assert!(
            matches!(
                e,
                PolicyError::HostPath {
                    field: "devices",
                    ..
                }
            ),
            "{e:?}"
        );
        let e = with_bind(serde_json::json!({"profiles": {"p": {"sources": ["x"]}}})).unwrap_err();
        assert!(
            matches!(
                e,
                PolicyError::HostPath {
                    field: "sources",
                    ..
                }
            ),
            "{e:?}"
        );
        let bad_key: Result<PolicyFile, _> = serde_json::from_value({
            let mut v = base();
            v["bind"] = serde_json::json!({"grants": {"A/b": []}});
            v
        });
        assert!(bad_key.is_err());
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
    fn docker_state_profiles() {
        let state = |extra: serde_json::Value| {
            let mut p = serde_json::json!({
                "sources": ["/pool1/docker/system/image/**", "/pool1/docker/system/containers"],
                "read_only": true,
                "docker_state": true
            });
            for (k, v) in extra.as_object().unwrap() {
                p[k] = v.clone();
            }
            p
        };
        let p = with_bind(serde_json::json!({
            "profiles": {"cadvisor": state(serde_json::json!({}))},
            "grants": {"monitoring/cadvisor": ["cadvisor"]}
        }))
        .unwrap();
        assert!(p.bind().profiles[&ProfileName::parse("cadvisor").unwrap()].docker_state);
        let refused = [
            (
                serde_json::json!({"profiles": {"s": state(serde_json::json!({"read_only": false}))},
                                   "grants": {"m/c": ["s"]}}),
                "read_only",
            ),
            (
                serde_json::json!({"profiles": {"s": state(serde_json::json!({"devices": ["/dev/dri"]}))},
                                   "grants": {"m/c": ["s"]}}),
                "devices",
            ),
            (
                serde_json::json!({"profiles": {"s": state(serde_json::json!({"contains_secrets": true}))},
                                   "grants": {"m/c": ["s"]}}),
                "contains_secrets",
            ),
            (
                serde_json::json!({"profiles": {"s": state(serde_json::json!({"sources": ["/pool1/docker/system/volumes/x"]}))},
                                   "grants": {"m/c": ["s"]}}),
                "beneath",
            ),
            (
                serde_json::json!({"profiles": {"s": state(serde_json::json!({"sources": ["/pool1/docker/system/**"]}))},
                                   "grants": {"m/c": ["s"]}}),
                "beneath",
            ),
            (
                serde_json::json!({"profiles": {"s": state(serde_json::json!({"sources": ["/proc"]}))},
                                   "grants": {"m/c": ["s"]}}),
                "beneath",
            ),
            (
                serde_json::json!({"profiles": {"s": state(serde_json::json!({}))},
                                   "global_profiles": ["s"]}),
                "global_profiles",
            ),
            (
                serde_json::json!({"profiles": {"s": state(serde_json::json!({}))},
                                   "grants": {"m": ["s"]}}),
                "project/service",
            ),
        ];
        for (b, why) in refused {
            let e = with_bind(b.clone()).unwrap_err();
            assert!(
                matches!(&e, PolicyError::DockerState { rule, .. } if rule.contains(why)),
                "{b}: {e:?}"
            );
        }
        // Unset, the field is not serialized.
        let v = serde_json::to_value(
            &with_bind(serde_json::json!({"profiles": {"p": {"sources": ["/x"]}}}))
                .unwrap()
                .file()
                .bind,
        )
        .unwrap();
        assert!(v["profiles"]["p"].get("docker_state").is_none());
    }

    #[test]
    fn classes_and_write_proxies() {
        let p = with_bind(serde_json::json!({
            "classes": ["host-metrics", "gpu", "gpu"],
            "write_proxies": ["portainer/socket-proxy", "traefik"]
        }))
        .unwrap();
        let b = p.bind();
        assert_eq!(b.classes, [BindClass::Gpu, BindClass::HostMetrics]);
        let proj = |s| ProjectName::parse(s).unwrap();
        let svc = |s| ServiceName::parse(s).unwrap();
        assert!(b.write_proxy_allowed(&proj("portainer"), &svc("socket-proxy")));
        assert!(!b.write_proxy_allowed(&proj("portainer"), &svc("agent")));
        assert!(b.write_proxy_allowed(&proj("traefik"), &svc("anything")));
        assert!(!b.write_proxy_allowed(&proj("other"), &svc("socket-proxy")));

        for bad in ["docker-socket", "GPU", "", "raw-disk"] {
            let e = with_bind(serde_json::json!({"classes": [bad]})).unwrap_err();
            assert_eq!(
                e,
                PolicyError::UnknownClass {
                    name: bad.to_string()
                }
            );
        }
        for bad in ["A/b", "a/b/c", "a/", ""] {
            let mut v = base();
            v["bind"] = serde_json::json!({"write_proxies": [bad]});
            assert!(
                serde_json::from_value::<PolicyFile>(v).is_err(),
                "write_proxies {bad:?}"
            );
        }
        // Unused, the fields are not serialized: the wire shape is unchanged.
        let v = serde_json::to_value(&policy(base()).unwrap().file().bind).unwrap();
        assert!(v.get("classes").is_none() && v.get("write_proxies").is_none());
    }

    fn with_compose(compose: serde_json::Value) -> Result<Policy, PolicyError> {
        let mut v = base();
        v["compose"] = compose;
        policy(v)
    }

    #[test]
    fn compose_grants() {
        let p = with_compose(serde_json::json!({"grants": {
            "media-curator/whisper": {
                "image": "ghcr.io/x/whisper@sha256:00",
                "gpu": true,
                "group_add": ["video", "44"],
                "volumes": ["media-library", "models_cache"]
            },
            "net/vpn": {"cap_add": ["NET_ADMIN"], "host_network": true}
        }}))
        .unwrap();
        let proj = |s| ProjectName::parse(s).unwrap();
        let svc = |s| ServiceName::parse(s).unwrap();
        let c = p.compose();
        let w = c.grant(&proj("media-curator"), &svc("whisper")).unwrap();
        assert!(w.gpu && !w.privileged && w.cap_add.is_empty());
        assert_eq!(w.group_add, ["video", "44"]);
        assert_eq!(w.volumes, ["media-library", "models_cache"]);
        assert_eq!(
            c.grant(&proj("net"), &svc("vpn")).unwrap().cap_add,
            ["NET_ADMIN"]
        );
        assert!(w.devices.is_empty());
        let p = with_compose(serde_json::json!({"grants": {"box/app": {"devices": [
            "nvidia.com/gpu=0",
            "nvidia.com/gpu=GPU-8f6c1a2b-0d1e",
            "amd.com/gpu=all",
            "vendor.example/class_a=dev:1.2"
        ]}}}))
        .unwrap();
        assert_eq!(
            p.compose()
                .grant(&proj("box"), &svc("app"))
                .unwrap()
                .devices
                .len(),
            4
        );
        assert!(c.grant(&proj("media-curator"), &svc("api")).is_none());
        assert!(c.grant(&proj("other"), &svc("whisper")).is_none());
        // Absent, the section is empty and not serialized.
        let p = policy(base()).unwrap();
        assert_eq!(p.compose(), &Compose::default());
        let v = serde_json::to_value(p.file()).unwrap();
        assert!(v.get("compose").is_none());

        let refused = [
            // A bare project.
            (serde_json::json!({"media-curator": {"gpu": true}}), ""),
            (
                serde_json::json!({"a/b": {"cap_add": ["ALL"]}}),
                ".cap_add entry \"ALL\"",
            ),
            (
                serde_json::json!({"a/b": {"cap_add": ["CAP_NET_ADMIN"]}}),
                ".cap_add entry \"CAP_NET_ADMIN\"",
            ),
            (
                serde_json::json!({"a/b": {"cap_add": ["net_admin"]}}),
                ".cap_add entry \"net_admin\"",
            ),
            (serde_json::json!({"a/b": {"image": ""}}), ".image"),
            (serde_json::json!({"a/b": {"image": "x:$TAG"}}), ".image"),
            (serde_json::json!({"a/b": {"image": "x y"}}), ".image"),
            (
                serde_json::json!({"a/b": {"group_add": ["-x"]}}),
                ".group_add entry \"-x\"",
            ),
            (
                serde_json::json!({"a/b": {"volumes": ["shared*"]}}),
                ".volumes entry \"shared*\"",
            ),
            (
                serde_json::json!({"a/b": {"volumes": ["-v"]}}),
                ".volumes entry \"-v\"",
            ),
            (
                serde_json::json!({"a/b": {"volumes": ["media", "media"]}}),
                ".volumes entry \"media\"",
            ),
            (
                serde_json::json!({"a/b": {"networks": ["lan*"]}}),
                ".networks entry \"lan*\"",
            ),
            (
                serde_json::json!({"a/b": {"networks": ["lan", "lan"]}}),
                ".networks entry \"lan\"",
            ),
            (
                serde_json::json!({"a/b": {"group_add": ["a b"]}}),
                ".group_add entry \"a b\"",
            ),
            (
                serde_json::json!({"a/b": {"devices": ["/dev/dri/renderD128"]}}),
                ".devices entry \"/dev/dri/renderD128\"",
            ),
            (
                serde_json::json!({"a/b": {"devices": ["nvidia.com/gpu=*"]}}),
                ".devices entry \"nvidia.com/gpu=*\"",
            ),
            (
                serde_json::json!({"a/b": {"devices": ["nvidia.com/*=0"]}}),
                ".devices entry \"nvidia.com/*=0\"",
            ),
            (
                serde_json::json!({"a/b": {"devices": ["nvidia.com/gpu"]}}),
                ".devices entry \"nvidia.com/gpu\"",
            ),
            (
                serde_json::json!({"a/b": {"devices": ["gpu=0"]}}),
                ".devices entry \"gpu=0\"",
            ),
            (
                serde_json::json!({"a/b": {"devices": ["cdi:nvidia.com/gpu=0"]}}),
                ".devices entry \"cdi:nvidia.com/gpu=0\"",
            ),
            (
                serde_json::json!({"a/b": {"devices": ["nvidia.com/gpu="]}}),
                ".devices entry \"nvidia.com/gpu=\"",
            ),
            (
                serde_json::json!({"a/b": {"devices": ["nvidia.com/gpu=0,1"]}}),
                ".devices entry \"nvidia.com/gpu=0,1\"",
            ),
            (
                serde_json::json!({"a/b": {"devices": ["nvidia.com/gpu=0", "nvidia.com/gpu=0"]}}),
                ".devices entry \"nvidia.com/gpu=0\"",
            ),
            (
                serde_json::json!({"a/b": {"devices": [""]}}),
                ".devices entry \"\"",
            ),
        ];
        for (grants, want) in refused {
            let e = with_compose(serde_json::json!({"grants": grants})).unwrap_err();
            assert!(
                matches!(&e, PolicyError::ComposeGrant { field, .. } if field == want),
                "{grants}: {e:?}"
            );
        }
        // No wildcard or global key parses, and no unknown allowance.
        for bad in [
            serde_json::json!({"grants": {"*/x": {}}}),
            serde_json::json!({"grants": {"a/*": {}}}),
            serde_json::json!({"grants": {"*": {}}}),
            serde_json::json!({"grants": {"": {}}}),
            serde_json::json!({"global": {"privileged": true}}),
            serde_json::json!({"grants": {"a/b": {"everything": true}}}),
        ] {
            let mut v = base();
            v["compose"] = bad.clone();
            assert!(serde_json::from_value::<PolicyFile>(v).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_node_network_list() {
        // Absent: empty, and nothing serialized.
        let p = policy(base()).unwrap();
        assert!(p.compose().networks().is_empty());
        let v = serde_json::to_value(p.file()).unwrap();
        assert!(v.get("compose").is_none());
        // A list alone is a section: it is kept and serialized.
        let p = with_compose(
            serde_json::json!({"networks": ["net-traefik", "net-internet", "bridge"]}),
        )
        .unwrap();
        let got: Vec<&str> = p.compose().networks().iter().map(String::as_str).collect();
        assert_eq!(got, ["bridge", "net-internet", "net-traefik"]);
        let v = serde_json::to_value(p.file()).unwrap();
        assert_eq!(
            v["compose"]["networks"],
            serde_json::json!(["net-traefik", "net-internet", "bridge"])
        );
        // A bad name, a duplicate and the reserved names fail the load.
        for (bad, why) in [
            ("net*", "docker network name"),
            ("-net", "docker network name"),
            ("", "docker network name"),
            ("a b", "docker network name"),
            ("host", "host_network"),
            ("none", "no networking"),
            ("default", "<project>_default"),
        ] {
            let e = with_compose(serde_json::json!({"networks": [bad]})).unwrap_err();
            assert!(
                matches!(&e, PolicyError::ComposeNetwork { entry, rule } if entry == bad && rule.contains(why)),
                "{bad}: {e:?}"
            );
            assert!(e.to_string().starts_with("compose.networks entry"), "{e}");
        }
        let e = with_compose(serde_json::json!({"networks": ["lan", "wan", "lan"]})).unwrap_err();
        assert!(
            matches!(&e, PolicyError::ComposeNetwork { entry, rule } if entry == "lan" && *rule == "is listed twice"),
            "{e:?}"
        );
        // Not a list of names.
        for bad in [
            serde_json::json!("lan"),
            serde_json::json!([1]),
            serde_json::json!({"lan": true}),
        ] {
            let mut v = base();
            v["compose"] = serde_json::json!({"networks": bad});
            assert!(serde_json::from_value::<PolicyFile>(v).is_err(), "{bad}");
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
        // The budget travels with the grants through `meta.policy_get`.
        let p = with_compose(serde_json::json!({
            "pull_budget_secs": 60,
            "grants": {"net/vpn": {"host_network": true}}
        }))
        .unwrap();
        let v = serde_json::to_value(p.file()).unwrap();
        assert_eq!(v["compose"]["pull_budget_secs"], 60);
        assert!(v["compose"]["grants"]["net/vpn"].is_object());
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
            exec_into_privileged: p.exec_into_privileged(),
            roots: p.file().roots.clone(),
            fs: p.file().fs.clone(),
            bind: p.file().bind.clone(),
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
            exec_into_privileged: p.exec_into_privileged(),
            roots: p.file().roots.clone(),
            fs: p.file().fs.clone(),
            bind: p.file().bind.clone(),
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
            exec_into_privileged: p.exec_into_privileged(),
            roots: p.file().roots.clone(),
            fs: p.file().fs.clone(),
            bind: p.file().bind.clone(),
            compose: p.file().compose.clone(),
        };
        assert!(get.to_file().snapshots.is_none());
    }
}
