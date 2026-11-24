//! The caller's role (§4.3): the `role` member every op that judges or
//! touches content carries in its params.
//!
//! The controller asserts it; the helper trusts it (whoever holds the
//! controller's SSH key is already root-equivalent on the node). On the
//! wire it is externally tagged, like `ComposeVerb::Kill`:
//!
//! - `"admin"`: the owner (OAuth operator sessions and the `hlctrl` CLI);
//! - `{"tenant": {"projects": [..], "allowance": {..}}}`: a grant token,
//!   with the projects it may touch and its resolved allowance.
//!
//! The member is required, so a request without it is a `schema` error
//! naming `role`: a caller that does not say who it is fails closed.
//!
//! Every value is validated on decode, like the rest of [`super::types`]:
//! no wildcard (`*`, `?`, `[`), no NUL or control character, bounded
//! lengths, and every list at most [`ROLE_LIST_MAX`] entries. Nothing is
//! sanitized.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};

use super::types::{NameError, ProjectName, ServiceName};

/// The most entries any list of a role (the allowance's entries included)
/// may hold.
pub const ROLE_LIST_MAX: usize = 256;

/// Who a request is made for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The owner, as sysadmin.
    Admin,
    /// A grant token: confined to its projects and its allowance. Boxed:
    /// the allowance is large and `admin` carries nothing.
    Tenant(Box<TenantRole>),
}

impl Role {
    /// A tenant confined to `projects`, with nothing allowed beyond them.
    pub fn tenant(projects: ProjectSet) -> Self {
        Role::Tenant(Box::new(TenantRole::new(projects, Allowance::default())))
    }

    /// Which kind of caller this is, without its scope.
    pub fn kind(&self) -> CallerKind {
        match self {
            Role::Admin => CallerKind::Admin,
            Role::Tenant(_) => CallerKind::Tenant,
        }
    }
}

/// Which kind of caller a request serves, without its scope: what the
/// compiled-in floor table ([`crate::floor::refuses`]) is keyed on. Never on
/// the wire; [`Role`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallerKind {
    Admin,
    Tenant,
}

/// A tenant's scope: the projects it may touch, and what it may use outside
/// them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TenantRole {
    projects: ProjectSet,
    #[serde(default, skip_serializing_if = "Allowance::is_empty")]
    allowance: Allowance,
}

impl TenantRole {
    pub fn new(projects: ProjectSet, allowance: Allowance) -> Self {
        Self {
            projects,
            allowance,
        }
    }

    pub fn projects(&self) -> &ProjectSet {
        &self.projects
    }

    pub fn allowance(&self) -> &Allowance {
        &self.allowance
    }
}

/// The projects a tenant may touch: at most [`ROLE_LIST_MAX`], no
/// duplicate. Empty for a call that concerns no project: such a tenant is
/// confined to no project at all.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "Vec<ProjectName>", into = "Vec<ProjectName>")]
pub struct ProjectSet(BTreeSet<ProjectName>);

impl ProjectSet {
    /// The set holding `project` alone.
    pub fn one(project: ProjectName) -> Self {
        Self(BTreeSet::from([project]))
    }

    /// The empty set: a tenant confined to no project.
    pub fn none() -> Self {
        Self(BTreeSet::new())
    }

    pub fn contains(&self, project: &ProjectName) -> bool {
        self.0.contains(project)
    }

    pub fn iter(&self) -> impl Iterator<Item = &ProjectName> {
        self.0.iter()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Why a [`ProjectSet`] was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProjectSetError {
    #[error("projects: at most {ROLE_LIST_MAX} entries")]
    TooMany,
    #[error("projects: {0} is listed twice")]
    Duplicate(ProjectName),
}

impl TryFrom<Vec<ProjectName>> for ProjectSet {
    type Error = ProjectSetError;
    fn try_from(v: Vec<ProjectName>) -> Result<Self, ProjectSetError> {
        if v.len() > ROLE_LIST_MAX {
            return Err(ProjectSetError::TooMany);
        }
        let mut set = BTreeSet::new();
        for p in v {
            if set.contains(&p) {
                return Err(ProjectSetError::Duplicate(p));
            }
            set.insert(p);
        }
        Ok(Self(set))
    }
}

impl From<ProjectSet> for Vec<ProjectName> {
    fn from(s: ProjectSet) -> Self {
        s.0.into_iter().collect()
    }
}

/// What a tenant may use outside its projects: a list of entries, each one
/// grant rule's allowance (or the server's `shared` set) with the services it
/// applies to. The controller resolves it; the helper only validates and
/// matches it.
///
/// Entries are judged independently: an item is admitted by one entry that
/// applies to the service and admits it, and an entry's `secret_mounts`
/// widens only that entry's own binds. Two entries may name
/// the same services; nothing is merged.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Allowance {
    /// At most [`ROLE_LIST_MAX`].
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded"
    )]
    pub entries: Vec<AllowanceEntry>,
    /// Exec into (and a one-shot of) a privileged container.
    #[serde(default, skip_serializing_if = "is_false")]
    pub exec_privileged: bool,
    /// The project's trusted (dev/test) mode, set by the owner in the
    /// controller's `server.yaml` (`trusted_projects`), never by a grant: a
    /// host path of the project's own directory tree that only its place in
    /// the tree kept out is admitted without an allowance entry or a
    /// baseline item (the compose decider's trusted lift). It lifts no
    /// floor, and nothing that names no path.
    #[serde(default, skip_serializing_if = "is_false")]
    pub trusted: bool,
}

impl Allowance {
    /// One entry for every service.
    pub fn all(fields: AllowanceFields) -> Self {
        Self {
            entries: vec![AllowanceEntry::all(fields)],
            exec_privileged: false,
            trusted: false,
        }
    }

    /// An entry `all` for every service (when it allows anything), then one
    /// entry per service of `services`, each for that service alone.
    pub fn from_parts(
        all: AllowanceFields,
        services: impl IntoIterator<Item = (ServiceName, AllowanceFields)>,
    ) -> Self {
        let mut entries = Vec::new();
        if !all.is_empty() {
            entries.push(AllowanceEntry::all(all));
        }
        entries.extend(
            services
                .into_iter()
                .map(|(s, f)| AllowanceEntry::services(vec![s], f)),
        );
        Self {
            entries,
            exec_privileged: false,
            trusted: false,
        }
    }

    /// Nothing allowed: no entry allows anything and neither flag is set.
    pub fn is_empty(&self) -> bool {
        self.entries.iter().all(|e| e.fields.is_empty()) && !self.exec_privileged && !self.trusted
    }

    /// The fields of every entry that applies to `service`, in order. Each
    /// is judged on its own.
    pub fn fields_for(&self, service: &ServiceName) -> Vec<&AllowanceFields> {
        self.entries
            .iter()
            .filter(|e| e.applies_to(service))
            .map(|e| &e.fields)
            .collect()
    }

    /// The fields of every entry that applies to every service.
    pub fn fields_for_all(&self) -> impl Iterator<Item = &AllowanceFields> {
        self.entries
            .iter()
            .filter(|e| e.services.is_empty())
            .map(|e| &e.fields)
    }
}

/// One entry of an [`Allowance`]: its fields, for `services` (empty: every
/// service of the project).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AllowanceEntry {
    /// At most [`ROLE_LIST_MAX`]; empty applies to every service.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded"
    )]
    pub services: Vec<ServiceName>,
    #[serde(default, skip_serializing_if = "AllowanceFields::is_empty")]
    pub fields: AllowanceFields,
}

impl AllowanceEntry {
    /// `fields` for every service.
    pub fn all(fields: AllowanceFields) -> Self {
        Self {
            services: Vec::new(),
            fields,
        }
    }

    /// `fields` for `services` only.
    pub fn services(services: Vec<ServiceName>, fields: AllowanceFields) -> Self {
        Self { services, fields }
    }

    /// Whether the entry applies to `service`.
    pub fn applies_to(&self, service: &ServiceName) -> bool {
        self.services.is_empty() || self.services.contains(service)
    }
}

/// One set of allowance fields. Every field is optional and omitted when
/// empty.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AllowanceFields {
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded"
    )]
    pub networks: Vec<NetworkName>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded"
    )]
    pub volumes: Vec<VolumeGrant>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded"
    )]
    pub binds: Vec<BindGrant>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded"
    )]
    pub bind_classes: Vec<BindClassName>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded"
    )]
    pub devices: Vec<DeviceName>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub gpu: bool,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded"
    )]
    pub cap_add: Vec<CapName>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded"
    )]
    pub group_add: Vec<GroupName>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub privileged: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub host_network: bool,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded"
    )]
    pub host_namespaces: Vec<NamespaceKind>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded"
    )]
    pub security_opt: Vec<SecurityOpt>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded"
    )]
    pub device_cgroup_rules: Vec<CgroupRule>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded"
    )]
    pub log_drivers: Vec<LogDriverName>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded"
    )]
    pub volume_drivers: Vec<VolumeDriverKind>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "bounded"
    )]
    pub network_drivers: Vec<NetworkDriverKind>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub annotations: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub oom: bool,
    /// A bind this same allowance admits by `binds` skips the secret checks
    /// (the project directory's ancestors, the `secrets/` scan, other
    /// projects' `secrets/` directories, rule 8): a backup service reading
    /// whole pools.
    #[serde(default, skip_serializing_if = "is_false")]
    pub secret_mounts: bool,
}

impl AllowanceFields {
    /// Nothing allowed.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// A list of at most [`ROLE_LIST_MAX`] entries.
fn bounded<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let v = Vec::<T>::deserialize(d)?;
    if v.len() > ROLE_LIST_MAX {
        return Err(serde::de::Error::custom(format!(
            "at most {ROLE_LIST_MAX} entries"
        )));
    }
    Ok(v)
}

// ---------------------------------------------------------------------------
// Newtypes
// ---------------------------------------------------------------------------

/// The rules every allowance string shares: non-empty, at most `max` bytes,
/// no NUL or control character, no wildcard.
fn common(s: &str, max: usize) -> Result<(), &'static str> {
    if s.is_empty() {
        return Err("must not be empty");
    }
    if s.len() > max {
        return Err("too long");
    }
    if s.chars().any(char::is_control) {
        return Err("must not contain NUL or control characters");
    }
    if s.contains(['*', '?', '[']) {
        return Err("must not contain a wildcard (`*`, `?`, `[`)");
    }
    Ok(())
}

/// Declare a `String`-backed allowance newtype validated by `$validate` on
/// decode, after [`common`] with `$max`.
macro_rules! role_newtype {
    ($(#[$meta:meta])* $name:ident, $what:literal, $max:expr, $validate:expr) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[cfg_attr(test, derive(schemars::JsonSchema))]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl $name {
            /// Parse a caller-supplied value.
            ///
            /// # Errors
            ///
            /// [`NameError`] naming the rule the value broke.
            pub fn parse(s: &str) -> Result<Self, NameError> {
                let check: fn(&str) -> Result<(), &'static str> = $validate;
                common(s, $max)
                    .and_then(|()| check(s))
                    .map_err(|rule| NameError {
                        what: $what,
                        value: s.chars().take(128).collect(),
                        rule,
                    })?;
                Ok(Self(s.to_string()))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = NameError;
            fn try_from(s: String) -> Result<Self, NameError> {
                Self::parse(&s)
            }
        }

        impl From<$name> for String {
            fn from(v: $name) -> String {
                v.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

fn docker_object(s: &str) -> Result<(), &'static str> {
    if super::types::is_docker_object_name(s) {
        Ok(())
    } else {
        Err("must match [A-Za-z0-9][A-Za-z0-9_.-]*")
    }
}

role_newtype!(
    /// A docker network name, as docker lists one.
    NetworkName,
    "network name",
    255,
    docker_object
);

role_newtype!(
    /// A docker volume name, as docker lists one.
    VolumeName,
    "volume name",
    255,
    docker_object
);

role_newtype!(
    /// An absolute path in its one normalised spelling: no `..`, `.`, `//`
    /// or trailing `/`. A value in any other spelling is refused, never
    /// repaired.
    AbsPath,
    "absolute path",
    4096,
    |s| match crate::path::NormPath::parse(s) {
        Ok(p) if p.to_string() == s => Ok(()),
        Ok(_) => Err("must be normalised (no `.`, `//` or trailing `/`)"),
        Err(_) => Err("must be an absolute path without `..`"),
    }
);

role_newtype!(
    /// A device: an absolute path under `/dev`, or a CDI name
    /// (`vendor.com/class=name`).
    DeviceName,
    "device name",
    255,
    |s| {
        if let Some(rest) = s.strip_prefix("/dev/") {
            return match crate::path::NormPath::parse(s) {
                Ok(p) if p.to_string() == s && !rest.is_empty() => Ok(()),
                _ => Err("must be a normalised path under /dev"),
            };
        }
        let Some((kind, name)) = s.split_once('=') else {
            return Err("must be a path under /dev or a CDI name vendor/class=name");
        };
        let Some((vendor, class)) = kind.split_once('/') else {
            return Err("must be a path under /dev or a CDI name vendor/class=name");
        };
        let part = |p: &str| {
            !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        };
        if part(vendor) && part(class) && part(name) && !s.starts_with('-') {
            Ok(())
        } else {
            Err("must be a path under /dev or a CDI name vendor/class=name")
        }
    }
);

role_newtype!(
    /// A capability in its bare spelling (`NET_ADMIN`): one of
    /// [`crate::policy::caps::CAPABILITIES`]. `ALL` is refused: an allowance
    /// names each capability it grants.
    CapName,
    "capability",
    32,
    |s| {
        if s.eq_ignore_ascii_case("ALL") || s.eq_ignore_ascii_case("CAP_ALL") {
            return Err("`ALL` is not grantable; name each capability");
        }
        if crate::policy::caps::CAPABILITIES.contains(&s) {
            Ok(())
        } else {
            Err("must be a capability in its bare upper-case spelling (NET_ADMIN)")
        }
    }
);

role_newtype!(
    /// A supplementary group, by name or numeric id: 1–32 bytes of
    /// `[A-Za-z0-9._-]`, not starting with `-` or `.`.
    GroupName,
    "group name",
    32,
    |s| {
        if s.starts_with(['-', '.']) {
            return Err("must not start with `-` or `.`");
        }
        if s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        {
            Ok(())
        } else {
            Err("must match [A-Za-z0-9._-]{1,32}")
        }
    }
);

role_newtype!(
    /// A `security_opt` entry (`apparmor=unconfined`,
    /// `no-new-privileges:true`): printable ASCII without spaces.
    SecurityOpt,
    "security option",
    256,
    |s| {
        if s.starts_with('-') {
            return Err("must not start with `-`");
        }
        if s.chars().all(|c| c.is_ascii_graphic()) {
            Ok(())
        } else {
            Err("must be printable ASCII without spaces")
        }
    }
);

role_newtype!(
    /// A `device_cgroup_rules` entry: `<a|b|c> <major>:<minor> <rwm>`, with
    /// numeric major and minor (a `*` is a wildcard and is refused).
    CgroupRule,
    "device cgroup rule",
    64,
    |s| {
        let bad = "must be `<a|b|c> <major>:<minor> <rwm>`";
        let mut parts = s.split(' ');
        let (Some(kind), Some(dev), Some(access), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad);
        };
        let Some((major, minor)) = dev.split_once(':') else {
            return Err(bad);
        };
        let num = |p: &str| !p.is_empty() && p.len() <= 10 && p.chars().all(|c| c.is_ascii_digit());
        let access_ok = !access.is_empty()
            && access.len() <= 3
            && access.chars().all(|c| matches!(c, 'r' | 'w' | 'm'));
        if matches!(kind, "a" | "b" | "c") && num(major) && num(minor) && access_ok {
            Ok(())
        } else {
            Err(bad)
        }
    }
);

role_newtype!(
    /// A logging driver name (`json-file`, `local`, `syslog`).
    LogDriverName,
    "log driver",
    64,
    |s| {
        let mut chars = s.chars();
        if chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        {
            Ok(())
        } else {
            Err("must match [A-Za-z0-9][A-Za-z0-9_.-]*")
        }
    }
);

/// A named volume mount an allowance admits.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct VolumeGrant {
    pub name: VolumeName,
    pub mode: Mode,
}

/// A bind mount an allowance admits: the source and everything beneath it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BindGrant {
    pub source: AbsPath,
    pub mode: Mode,
}

/// A mount's access: `rw` subsumes `ro`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Ro,
    Rw,
}

impl Mode {
    /// Whether a grant of `self` admits a mount of `wanted`.
    pub fn admits(self, wanted: Mode) -> bool {
        self == Mode::Rw || wanted == Mode::Ro
    }
}

/// A compiled-in bind class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum BindClassName {
    Gpu,
    HostMetrics,
    HostLogs,
    DockerState,
}

/// A host namespace a service may join.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NamespaceKind {
    Pid,
    Ipc,
    Uts,
    Cgroup,
    Userns,
}

/// The docker socket proxy tier an allowance admits.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ProxyTier {
    #[default]
    None,
    Read,
    Write,
}

impl ProxyTier {
    pub fn is_none(&self) -> bool {
        *self == ProxyTier::None
    }
}

/// A volume driver an allowance admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum VolumeDriverKind {
    Nfs,
    Cifs,
}

/// A network driver an allowance admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum NetworkDriverKind {
    Macvlan,
    Ipvlan,
}

/// Test support: `params` with `"role": "admin"` added when `method` takes
/// a role and `params` names none. A test about the role itself passes its
/// own.
#[cfg(test)]
pub(crate) fn as_admin(method: &str, params: serde_json::Value) -> serde_json::Value {
    let mut params = params;
    let takes = super::Method::from_wire(method).is_some_and(super::Method::takes_role);
    if let (true, Some(map)) = (takes, params.as_object_mut()) {
        map.entry("role")
            .or_insert_with(|| serde_json::json!("admin"));
    }
    params
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn role(v: Value) -> Result<Role, String> {
        serde_json::from_value(v).map_err(|e| e.to_string())
    }

    fn p(s: &str) -> ProjectName {
        ProjectName::parse(s).unwrap()
    }

    #[test]
    fn admin_is_a_bare_string() {
        assert_eq!(serde_json::to_value(Role::Admin).unwrap(), json!("admin"));
        assert_eq!(role(json!("admin")).unwrap(), Role::Admin);
    }

    #[test]
    fn tenant_is_externally_tagged_and_round_trips() {
        let web = || ServiceName::parse("web").unwrap();
        let mut allowance = Allowance::from_parts(
            AllowanceFields {
                networks: vec![NetworkName::parse("net-traefik").unwrap()],
                cap_add: vec![CapName::parse("NET_ADMIN").unwrap()],
                secret_mounts: true,
                group_add: vec![GroupName::parse("video").unwrap()],
                binds: vec![BindGrant {
                    source: AbsPath::parse("/srv/media").unwrap(),
                    mode: Mode::Ro,
                }],
                ..AllowanceFields::default()
            },
            [(
                web(),
                AllowanceFields {
                    host_network: true,
                    annotations: true,
                    ..AllowanceFields::default()
                },
            )],
        );
        // Two entries for one service stay two.
        allowance.entries.push(AllowanceEntry::services(
            vec![web()],
            AllowanceFields {
                oom: true,
                ..AllowanceFields::default()
            },
        ));
        allowance.exec_privileged = true;
        allowance.trusted = true;
        let r = Role::Tenant(Box::new(TenantRole::new(
            ProjectSet::try_from(vec![p("app"), p("db")]).unwrap(),
            allowance,
        )));
        let wire = serde_json::to_value(&r).unwrap();
        assert_eq!(
            wire,
            json!({"tenant": {
                "projects": ["app", "db"],
                "allowance": {
                    "entries": [
                        {"fields": {
                            "networks": ["net-traefik"],
                            "binds": [{"source": "/srv/media", "mode": "ro"}],
                            "cap_add": ["NET_ADMIN"],
                            "group_add": ["video"],
                            "secret_mounts": true,
                        }},
                        {"services": ["web"],
                         "fields": {"host_network": true, "annotations": true}},
                        {"services": ["web"], "fields": {"oom": true}},
                    ],
                    "exec_privileged": true,
                    "trusted": true,
                },
            }})
        );
        assert_eq!(role(wire).unwrap(), r);
    }

    /// The trusted flag alone is an allowance: not empty, so it is sent;
    /// unset, it is omitted and decodes as off.
    #[test]
    fn the_trusted_flag_alone_is_sent_and_off_by_default() {
        let a = Allowance {
            trusted: true,
            ..Allowance::default()
        };
        assert!(!a.is_empty());
        let r = Role::Tenant(Box::new(TenantRole::new(ProjectSet::one(p("app")), a)));
        let wire = serde_json::to_value(&r).unwrap();
        assert_eq!(
            wire,
            json!({"tenant": {"projects": ["app"], "allowance": {"trusted": true}}})
        );
        assert_eq!(role(wire).unwrap(), r);
        let Role::Tenant(off) =
            role(json!({"tenant": {"projects": ["app"], "allowance": {}}})).unwrap()
        else {
            panic!("not a tenant")
        };
        assert!(!off.allowance().trusted);
    }

    #[test]
    fn an_empty_allowance_is_omitted_and_defaults() {
        let r = Role::tenant(ProjectSet::one(p("app")));
        let wire = serde_json::to_value(&r).unwrap();
        assert_eq!(wire, json!({"tenant": {"projects": ["app"]}}));
        assert_eq!(role(wire).unwrap(), r);
    }

    #[test]
    fn unknown_members_are_refused_at_every_level() {
        for v in [
            json!({"tenant": {"projects": ["app"], "extra": 1}}),
            json!({"tenant": {"projects": ["app"], "allowance": {"extra": 1}}}),
            json!({"tenant": {"projects": ["app"], "allowance": {"entries": [{"fields": {"extra": 1}}]}}}),
            json!({"tenant": {"projects": ["app"], "allowance": {"entries": [{"services": ["web"], "fields": {"extra": 1}}]}}}),
            json!({"tenant": {"projects": ["app"], "allowance": {"entries": [{"fields": {}, "extra": 1}]}}}),
            json!({"tenant": {"projects": ["app"], "allowance": {"entries": [{"fields": {"binds": [{"source": "/srv", "mode": "ro", "x": 1}]}}]}}}),
            json!("root"),
            json!({"owner": {}}),
        ] {
            assert!(role(v.clone()).is_err(), "{v}");
        }
        assert!(
            role(json!({"tenant": {}}))
                .unwrap_err()
                .contains("projects")
        );
    }

    /// No allowance entry names an image: an entry applies to its services
    /// whatever image they run (CLAUDE.md, "Image Tags: The Owner's
    /// Policy"), so a role that still sends `image` is refused.
    #[test]
    fn an_allowance_image_is_refused() {
        let e = role(
            json!({"tenant": {"projects": ["app"], "allowance": {"entries": [
                {"services": ["web"], "fields": {"networks": ["net-a"], "image": "nginx"}}
            ]}}}),
        )
        .unwrap_err();
        assert!(e.contains("image"), "{e}");
    }

    /// No allowance field admits the docker socket (root on the node): it
    /// reaches a tenant only through the baseline, pinned to the service's
    /// definition, so a role that still sends `socket_proxy` is refused.
    #[test]
    fn an_allowance_socket_proxy_is_refused() {
        for tier in ["read", "write"] {
            let e = role(
                json!({"tenant": {"projects": ["app"], "allowance": {"entries": [
                    {"services": ["proxy"], "fields": {"socket_proxy": tier}}
                ]}}}),
            )
            .unwrap_err();
            assert!(e.contains("socket_proxy"), "{e}");
        }
    }

    #[test]
    fn wildcards_are_refused() {
        for v in [
            json!({"tenant": {"projects": ["app*"]}}),
            json!({"tenant": {"projects": ["app"], "allowance": {"entries": [{"fields": {"networks": ["net-*"]}}]}}}),
            json!({"tenant": {"projects": ["app"], "allowance": {"entries": [{"fields": {"volumes": [{"name": "v?", "mode": "rw"}]}}]}}}),
            json!({"tenant": {"projects": ["app"], "allowance": {"entries": [{"fields": {"binds": [{"source": "/srv/[ab]", "mode": "ro"}]}}]}}}),
            json!({"tenant": {"projects": ["app"], "allowance": {"entries": [{"fields": {"devices": ["/dev/video*"]}}]}}}),
            json!({"tenant": {"projects": ["app"], "allowance": {"entries": [{"fields": {"device_cgroup_rules": ["c *:* rwm"]}}]}}}),
            json!({"tenant": {"projects": ["app"], "allowance": {"entries": [{"fields": {"security_opt": ["label=*"]}}]}}}),
            json!({"tenant": {"projects": ["app"], "allowance": {"entries": [{"services": ["we*"]}]}}}),
        ] {
            assert!(role(v.clone()).is_err(), "{v}");
        }
    }

    #[test]
    fn cap_add_all_is_refused() {
        for cap in ["ALL", "all", "CAP_ALL"] {
            let e = role(
                json!({"tenant": {"projects": ["app"], "allowance": {"entries": [{"fields": {"cap_add": [cap]}}]}}}),
            )
            .unwrap_err();
            assert!(e.contains("not grantable"), "{cap}: {e}");
        }
        // Only the bare spelling of a known capability is accepted.
        for cap in ["CAP_NET_ADMIN", "net_admin", "NOT_A_CAP"] {
            assert!(CapName::parse(cap).is_err(), "{cap}");
        }
        assert!(CapName::parse("SYS_ADMIN").is_ok());
    }

    #[test]
    fn paths_are_taken_in_their_one_spelling() {
        assert!(AbsPath::parse("/srv/media").is_ok());
        for s in [
            "srv",
            "/srv/",
            "/srv//media",
            "/srv/./media",
            "/srv/../etc",
            "",
        ] {
            assert!(AbsPath::parse(s).is_err(), "{s:?}");
        }
        assert!(DeviceName::parse("/dev/dri/renderD128").is_ok());
        assert!(DeviceName::parse("nvidia.com/gpu=all").is_ok());
        for s in ["/dev/", "/dev/../etc/shadow", "/etc/passwd", "gpu"] {
            assert!(DeviceName::parse(s).is_err(), "{s:?}");
        }
    }

    #[test]
    fn project_sets_are_bounded_and_refuse_duplicates() {
        assert!(role(json!({"tenant": {"projects": ["app", "app"]}})).is_err());
        let many: Vec<String> = (0..=ROLE_LIST_MAX).map(|i| format!("p{i}")).collect();
        assert!(role(json!({"tenant": {"projects": many}})).is_err());
        let r = role(json!({"tenant": {"projects": []}})).unwrap();
        let Role::Tenant(t) = r else { panic!() };
        assert!(t.projects().is_empty());
    }

    #[test]
    fn lists_are_bounded() {
        let many: Vec<String> = (0..=ROLE_LIST_MAX).map(|i| format!("n{i}")).collect();
        let e = role(
            json!({"tenant": {"projects": ["app"], "allowance": {"entries": [{"fields": {"networks": many}}]}}}),
        )
        .unwrap_err();
        assert!(e.contains("at most"), "{e}");
        let entries: Vec<Value> = (0..=ROLE_LIST_MAX)
            .map(|_| json!({"services": ["web"], "fields": {"oom": true}}))
            .collect();
        let e = role(json!({"tenant": {"projects": ["app"], "allowance": {"entries": entries}}}))
            .unwrap_err();
        assert!(e.contains("at most"), "{e}");
    }

    #[test]
    fn cgroup_rules_and_modes() {
        assert!(CgroupRule::parse("c 189:0 rwm").is_ok());
        for s in ["c 189:0", "x 1:2 r", "c 1:2 rx", "c  1:2 r"] {
            assert!(CgroupRule::parse(s).is_err(), "{s:?}");
        }
        assert!(Mode::Rw.admits(Mode::Ro));
        assert!(Mode::Rw.admits(Mode::Rw));
        assert!(Mode::Ro.admits(Mode::Ro));
        assert!(!Mode::Ro.admits(Mode::Rw));
    }
}
