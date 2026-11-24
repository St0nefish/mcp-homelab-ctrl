//! A tenant's compose verdicts: its project, plus what its grant's
//! allowance and the project's baseline admit.
//!
//! A grant token works on its projects without supervision. Inside them it
//! may do anything; outside them it is contained:
//!
//! - a `Strict` finding (what the helper cannot vouch for between the check
//!   and the verb) is refused whatever the tenant holds;
//! - an `OutOfScope` finding is refused unless the project's [`Baseline`]
//!   holds its item, or the allowance admits it. The field that admits each
//!   item is [`Fields::admits`] (capabilities, volumes, networks, drivers)
//!   or [`Fields::admits_path`] (host paths: `binds`, `bind_classes`,
//!   `devices`). The docker socket (an elevated `socket_proxy` item) has no
//!   allowance field: it reaches a tenant only through a baseline that holds
//!   it under the service's recorded definition;
//! - a host path's secret checks (`floor:secret_dir`, `floor:scan_limit`,
//!   `floor:project_dir`, `writable_contains_*`) are never lifted by the
//!   item alone: a mount one allowance entry admits by its own `binds`,
//!   that same entry setting `secret_mounts`, is judged by its wide trail, which skips them as the bind check
//!   describes;
//! - a writable mount of the project's own compose file or `.env`
//!   (`floor:project_file`), or one that covers a file compose reads for
//!   the project (`writable_contains_compose_file`: a `-f` file, `.env`, an
//!   `env_file`), is refused whatever the tenant holds, its baseline
//!   included: a container that rewrites one changes what compose runs after
//!   the check judged the file ([`strict_for_tenant`]);
//! - the baseline never admits a path that reaches a `secrets/` the project
//!   may not deliver from (`floor:secret_dir`, `floor:foreign_secret`: another
//!   top-level project's, or one nested in no project of its tree;
//!   `floor:scan_limit`) or a writable mount above another mount's source
//!   (`writable_contains_mount`); only `secret_mounts`, through the wide
//!   trail, gets past them ([`strict_for_tenant`]);
//! - nor is the host's `/run/secrets` (`floor:run_secrets`): only the
//!   baseline admits it;
//! - the docker-state class (`bind_classes: [docker_state]`) is the one way
//!   past `floor:docker_system`: a read-only mount whose lexical and real
//!   paths both lie in docker's image or container state;
//! - an allowance entry (one grant rule's, for its services) admits its
//!   items whatever image the service runs: no rule here reads the image
//!   (CLAUDE.md, "Image Tags: The Owner's Policy").
//!
//! - a trusted project's tenant (the allowance's `trusted`, which only the
//!   owner sets, in the controller's `server.yaml`) is also admitted a host
//!   path of the project's own directory tree that only its place kept out
//!   ([`trusted_rule`]; the tree is [`Origin::Bind`]'s `own_tree`). Nothing
//!   else changes for it: every floor and secret check above holds, and an
//!   item that names no path (a capability, a device, a network) still needs
//!   its allowance field.
//!
//! What the allowance admits reports `allowance:<field>`; what the baseline
//! admits, `baseline`; what the trusted mode admits, `trusted`.
//!
//! A refused finding carries its [`Lift`]: what, if anything, would lift
//! it for this tenant (the `lift` of its `bind_denied` violation).

use crate::baseline::Baseline;
use crate::baseline::item::Item;
use crate::floor::FloorRule;
use crate::path::NormPath;
use crate::policy::classes::BindClass;
use crate::policy::{HostPathEntry, caps, is_at_or_beneath, is_docker_state_path};
use crate::proto::docker_ops::{BindRule, FixedBindRule as Fixed, HostPathKind};
use crate::proto::role::{
    AllowanceFields, BindClassName, Mode, NetworkDriverKind, TenantRole, VolumeDriverKind,
};
use crate::proto::types::ServiceName;

use super::super::bind::entry_matches;
use super::super::extract::HostPath;
use super::super::hostfs::HostFs;
use super::super::judge::{Class, Judged, Origin};
use super::{Decided, Lift, Refused, Verdict};

/// The rule a baseline item reports.
pub const BASELINE: &str = "baseline";

/// The rule a path the trusted mode admits reports.
pub const TRUSTED: &str = "trusted";

/// The rules the trusted mode lifts on a host path of the project's own
/// tree: those that refuse it for where it lies alone. That is a mount of
/// the project directory itself (`floor:project_dir`, and the `not_allowed`
/// rule 7 ends it at, as it is not strictly beneath the directory), and
/// another project's directory or file (`floor:other_project`), should the
/// judge ever place one inside this project's directory. Every other rule
/// holds: the secret checks, a writable mount over a file compose reads or
/// above another mount's source, the floor paths, `Strict` and `Keep`
/// findings.
fn trusted_rule(rule: &BindRule) -> bool {
    matches!(
        rule,
        BindRule::Fixed(Fixed::ProjectDir | Fixed::OtherProject | Fixed::NotAllowed)
    )
}

/// Every entry decided for `t`. `rest` holds no entry a `Keep` finding
/// stands on.
pub(super) fn decide<'f>(
    t: &TenantRole,
    baseline: &Baseline,
    rest: &'f [(usize, Judged)],
    fs: &dyn HostFs,
) -> Vec<Decided<'f>> {
    let d = Tenant {
        role: t,
        baseline,
        fs,
    };
    rest.iter().map(|(at, j)| (*at, j, d.verdict(j))).collect()
}

/// What lifts one out-of-scope finding of an entry: the allowance field
/// that admits its item, given the rule that names it.
type Admit<'a> = Box<dyn Fn(&BindRule, &Item) -> Option<&'static str> + 'a>;

/// What would lift one refused finding of an entry ([`Lift`]), given the
/// rule that names it and its item.
type Lifts<'a> = Box<dyn Fn(&BindRule, &Item) -> Lift + 'a>;

/// How one entry is walked: its trail, what lifts each out-of-scope finding
/// on it, and what would lift a refused one.
struct Admitter<'a> {
    trail: &'a [Class],
    admit: Admit<'a>,
    lifts: Lifts<'a>,
}

/// The allowance field of `t` that admits `item` (named by `rule`) on entry
/// `j`, as the tenant decider lifts it, without the baseline; `None` when none does. What a report's item status reads.
pub(super) fn field_for(
    t: &TenantRole,
    j: &Judged,
    rule: &BindRule,
    item: &Item,
    fs: &dyn HostFs,
) -> Option<&'static str> {
    let none = Baseline::empty();
    Tenant {
        role: t,
        baseline: &none,
        fs,
    }
    .field_for(j, rule, item)
}

struct Tenant<'a> {
    role: &'a TenantRole,
    baseline: &'a Baseline,
    fs: &'a dyn HostFs,
}

/// The host-path rules no allowance field lifts by the item: the secret
/// checks (only `secret_mounts` gets past them, through the wide trail), a
/// writable mount of the project's own compose file or `.env`, and the host
/// secret store. `floor:docker_system` is lifted by the docker-state class
/// alone ([`Tenant::bind`]).
fn never_by_item(rule: &BindRule) -> bool {
    matches!(
        rule,
        BindRule::Fixed(
            Fixed::SecretDir
                | Fixed::ScanLimit
                | Fixed::ProjectDir
                | Fixed::ProjectFile
                | Fixed::WritableContainsMount
                | Fixed::WritableContainsComposeFile
        ) | BindRule::Floor(FloorRule::RunSecrets | FloorRule::DockerSystem)
    )
}

/// The out-of-scope rules the baseline never admits for a tenant, nor any
/// allowance field by the item:
///
/// - a writable mount over a file compose reads for the project
///   (`floor:project_file`, `writable_contains_compose_file`). Compose reads
///   those files once for the render the check judges and again for the
///   verb, so a container that writes one runs config that was never
///   judged;
/// - a path that reaches another project's `secrets/` (`floor:secret_dir`,
///   `floor:foreign_secret`, `floor:scan_limit`): the baseline is per service
///   and survives an image swap, so an admin's backup mount of the projects
///   root would hand every project's secrets to the tenant's own code;
/// - a writable mount above another mount's source
///   (`writable_contains_mount`): the container could replace that source
///   before docker mounts it again at the next start.
///
/// A mount one allowance entry admits by its own `binds`, that entry setting
/// `secret_mounts`, is walked by its wide trail, which carries none of the secret checks it skips and no
/// `writable_contains_mount`: that is the one way past them.
pub(super) fn strict_for_tenant(rule: &BindRule) -> bool {
    matches!(
        rule,
        BindRule::Fixed(
            Fixed::ProjectFile
                | Fixed::WritableContainsComposeFile
                | Fixed::SecretDir
                | Fixed::ForeignSecret
                | Fixed::ScanLimit
                | Fixed::WritableContainsMount
        )
    )
}

/// The allowance entries of `role` that apply to `service` (for a
/// project-level finding, or a service name that does not parse, those
/// for every service).
fn fields_of<'a>(role: &'a TenantRole, service: Option<&str>) -> Fields<'a> {
    let a = role.allowance();
    match service.and_then(|s| ServiceName::parse(s).ok()) {
        Some(s) => Fields(a.fields_for(&s)),
        None => Fields(a.fields_for_all().collect()),
    }
}

impl Tenant<'_> {
    fn fields(&self, service: Option<&str>) -> Fields<'_> {
        fields_of(self.role, service)
    }

    /// Every allowance entry of the role, whatever services it applies to:
    /// what a refusal's `listed` is judged against.
    fn all(&self) -> Fields<'_> {
        Fields(
            self.role
                .allowance()
                .entries
                .iter()
                .map(|e| &e.fields)
                .collect(),
        )
    }

    /// Walked with every allowance entry that applies to the service.
    fn verdict(&self, j: &Judged) -> Verdict {
        let fields = self.fields(j.service.as_deref());
        let a = self.admitter(j, &fields);
        self.walk(j, &a)
    }

    /// The allowance field that admits `item` (named by `rule`) on entry
    /// `j`, as [`Self::verdict`] would lift it; `None` when no field does.
    /// For the report's item statuses: the baseline is not consulted.
    fn field_for(&self, j: &Judged, rule: &BindRule, item: &Item) -> Option<&'static str> {
        let fields = self.fields(j.service.as_deref());
        (self.admitter(j, &fields).admit)(rule, item)
    }

    /// The trail `j` is walked by and what lifts each out-of-scope finding
    /// on it: for a host path, the wide trail for a mount one entry admits
    /// by its own `binds` with `secret_mounts` set, and what admits the path;
    /// for anything else, its trail and the field that admits the item.
    fn admitter<'s>(&'s self, j: &'s Judged, fields: &'s Fields<'s>) -> Admitter<'s> {
        match j.origin() {
            Origin::Bind { hp, resolved, .. } => self.bind(j, fields, hp, resolved.as_ref()),
            Origin::Content | Origin::Fixed => Admitter {
                trail: j.trail(),
                admit: Box::new(|_, item| fields.admits(item)),
                lifts: Box::new(|rule, item| {
                    if strict_for_tenant(rule) {
                        return Lift::Floor;
                    }
                    match field_named(item) {
                        // The field an entry of the role lists it under, for
                        // another service or none.
                        Some(f) if self.all().admits(item) == Some(f) => Lift::Listed,
                        Some(f) => Lift::Allowance(f),
                        None => Lift::Baseline,
                    }
                }),
            },
        }
    }

    /// A host path: its trail (the wide one for a mount one entry admits by
    /// its own `binds` with `secret_mounts` set), each out-of-scope finding lifted
    /// by the baseline or by what admits the path.
    fn bind<'s>(
        &'s self,
        j: &'s Judged,
        fields: &'s Fields<'s>,
        hp: &'s HostPath,
        resolved: Option<&'s (NormPath, NormPath)>,
    ) -> Admitter<'s> {
        let Some((lex, real)) = resolved else {
            // Phase A ended the path: nothing resolved to admit, and no
            // field to name that would.
            return Admitter {
                trail: j.trail(),
                admit: Box::new(|_, _| None),
                lifts: Box::new(|rule, _| {
                    if strict_for_tenant(rule) {
                        Lift::Floor
                    } else {
                        Lift::Baseline
                    }
                }),
            };
        };
        let path = fields.admits_path(hp, lex, real, self.fs);
        let mount = hp.kind.is_mount() && hp.kind != HostPathKind::Device && hp.service.is_some();
        // Only an entry that grants `secret_mounts` lifts the secret checks,
        // and only for a bind that same entry grants.
        let whole = mount && fields.secret_bind(hp, lex, real, self.fs);
        let trail = match (whole, j.wide()) {
            (true, Some(wide)) => wide,
            _ => j.trail(),
        };
        // A read-only mount of docker's image or container state: what the
        // docker-state class admits, whether or not an entry holds it.
        let state_path =
            mount && hp.read_only && is_docker_state_path(lex) && is_docker_state_path(real);
        let state = state_path && fields.has_class(BindClassName::DockerState);
        // A secret-mount candidate's wide trail: a rule refused on the trail
        // and absent from the wide one is what `binds` with `secret_mounts`,
        // in one entry, gets past.
        let wide = if mount { j.wide() } else { None };
        let fs = self.fs;
        let lifts: Lifts<'s> = Box::new(move |rule, item| {
            let field = if let Some(wide) = wide
                && !wide.iter().any(|c| class_rule(c) == Some(rule))
            {
                "secret_mounts"
            } else if strict_for_tenant(rule) {
                return Lift::Floor;
            } else {
                match (rule, item) {
                    (BindRule::Floor(FloorRule::DockerSystem), Item::Bind { .. }) if state_path => {
                        "bind_classes"
                    }
                    (r, _) if never_by_item(r) => return Lift::Baseline,
                    (
                        _,
                        Item::ContainerRef { .. }
                        | Item::ForeignSecret { .. }
                        | Item::Include { .. }
                        | Item::SocketProxy { .. },
                    ) => return Lift::Baseline,
                    (_, Item::Bind { .. }) if hp.kind == HostPathKind::Device => "devices",
                    (_, Item::Bind { .. }) => "binds",
                    (_, other) => match field_named(other) {
                        Some(f) => f,
                        None => return Lift::Baseline,
                    },
                }
            };
            // An entry of the role lists the item under that very field,
            // for another service or none: a mismatch, not a missing grant.
            let all = self.all();
            let listed = match field {
                "secret_mounts" => all.secret_bind(hp, lex, real, fs),
                "bind_classes" if state_path => all.has_class(BindClassName::DockerState),
                "binds" | "devices" | "bind_classes" => {
                    all.admits_path(hp, lex, real, fs) == Some(field)
                }
                f => all.admits(item) == Some(f),
            };
            if listed {
                Lift::Listed
            } else {
                Lift::Allowance(field)
            }
        });
        let admit: Admit<'s> = Box::new(move |rule, item| match (rule, item) {
            (BindRule::Floor(FloorRule::DockerSystem), Item::Bind { .. }) => {
                state.then_some("bind_classes")
            }
            (r, _) if never_by_item(r) => None,
            // Another container's mounts, another project's secret, a
            // compose file outside the project and the docker socket: no
            // allowance field names them. The socket (root on the node) is
            // the baseline's alone, pinned to the service's definition.
            (
                _,
                Item::ContainerRef { .. }
                | Item::ForeignSecret { .. }
                | Item::Include { .. }
                | Item::SocketProxy { .. },
            ) => None,
            (_, Item::Bind { .. }) if state => Some("bind_classes"),
            _ => path,
        });
        Admitter {
            trail,
            admit,
            lifts,
        }
    }

    /// Whether the trusted mode lifts `rule` on `j`: the role carries the
    /// flag, `j` is a host path of the project's own tree
    /// ([`Origin::Bind`]'s `own_tree`) and `rule` is one [`trusted_rule`]
    /// names.
    fn trusted_lifts(&self, j: &Judged, rule: &BindRule) -> bool {
        self.role.allowance().trusted
            && matches!(j.origin(), Origin::Bind { own_tree: true, .. })
            && trusted_rule(rule)
    }

    /// Walk the admitter's trail: `Keep` and `Strict` refuse, and so does an
    /// `OutOfScope` finding [`strict_for_tenant`] names; any other is lifted
    /// by the baseline, or by `admit` (the allowance field that admits its
    /// item), or by the trusted mode ([`Self::trusted_lifts`]), else
    /// refused; the verdict is the first allowance field used, else the
    /// baseline, else [`TRUSTED`], else the last `InScope` rule. A refusal
    /// carries what would lift it (`lifts`; `floor` for `Keep` and
    /// `Strict`).
    fn walk(&self, j: &Judged, a: &Admitter<'_>) -> Verdict {
        let mut by_allowance: Option<&'static str> = None;
        let mut by_baseline = false;
        let mut by_trusted = false;
        let mut in_scope: Option<String> = None;
        for c in a.trail {
            match c {
                Class::Keep(r) | Class::Strict(r) => {
                    return Err(Refused::rule(r.clone()).lifted(Lift::Floor));
                }
                Class::InScope(r) => in_scope = Some(r.clone()),
                Class::OutOfScope { item, rule } => {
                    let refused =
                        || Refused::item(rule.clone(), item).lifted((a.lifts)(rule, item));
                    if strict_for_tenant(rule) {
                        return Err(refused());
                    }
                    if self.baseline.admits(j.service.as_deref(), item) {
                        by_baseline = true;
                        continue;
                    }
                    match (a.admit)(rule, item) {
                        Some(field) => {
                            by_allowance.get_or_insert(field);
                        }
                        None if self.trusted_lifts(j, rule) => by_trusted = true,
                        None => return Err(refused()),
                    }
                }
            }
        }
        if let Some(field) = by_allowance {
            return Ok(format!("allowance:{field}"));
        }
        if by_baseline {
            return Ok(BASELINE.to_string());
        }
        if by_trusted {
            return Ok(TRUSTED.to_string());
        }
        Ok(in_scope.unwrap_or_else(|| Fixed::NotAllowed.id().to_string()))
    }
}

/// The allowance entries that apply to one service (each one grant rule's,
/// or the server's `shared` set), each judged alone: an item is admitted
/// when one of them admits it.
pub(super) struct Fields<'a>(Vec<&'a AllowanceFields>);

impl Fields<'_> {
    fn any(&self, f: impl Fn(&AllowanceFields) -> bool) -> bool {
        self.0.iter().any(|a| f(a))
    }

    /// Whether one entry both sets `secret_mounts` and admits the host
    /// path by its own `binds` ([`binds_cover`]): `secret_mounts` from one
    /// entry never widens another entry's bind.
    fn secret_bind(&self, hp: &HostPath, lex: &NormPath, real: &NormPath, fs: &dyn HostFs) -> bool {
        self.any(|a| a.secret_mounts && binds_cover(a, hp, lex, real, fs))
    }

    fn has_class(&self, class: BindClassName) -> bool {
        self.any(|a| a.bind_classes.contains(&class))
    }

    /// The field that admits a host path: a device by `devices` (its path)
    /// or the `gpu` class; anything else by a `binds` entry covering it in
    /// a mode that admits the mount's, or by a non-device class (read-only
    /// mounts only).
    fn admits_path(
        &self,
        hp: &HostPath,
        lex: &NormPath,
        real: &NormPath,
        fs: &dyn HostFs,
    ) -> Option<&'static str> {
        let classes = || {
            self.0
                .iter()
                .flat_map(|a| a.bind_classes.iter())
                // Docker state is judged on both spellings ([`Tenant::bind`]).
                .filter(|c| **c != BindClassName::DockerState)
                .map(|c| bind_class(*c))
        };
        if hp.kind == HostPathKind::Device {
            let named = |a: &AllowanceFields| {
                a.devices
                    .iter()
                    .any(|d| d.as_str() == lex.to_string() || d.as_str() == real.to_string())
            };
            if self.any(named) {
                return Some("devices");
            }
            return classes()
                .any(|c| c.is_device() && class_matches(c, lex, real, fs))
                .then_some("bind_classes");
        }
        if self.any(|a| binds_cover(a, hp, lex, real, fs)) {
            return Some("binds");
        }
        let read_only_mount = hp.kind.is_mount() && !writable(hp);
        (read_only_mount && classes().any(|c| !c.is_device() && class_matches(c, lex, real, fs)))
            .then_some("bind_classes")
    }

    /// The field that admits a capability, volume, network or driver item;
    /// `None` for an item no allowance field names (another container's
    /// mounts, a foreign secret, an unknown key, a top-level key, an
    /// include): only the baseline holds those.
    pub(super) fn admits(&self, item: &Item) -> Option<&'static str> {
        let field =
            |name: &'static str, f: &dyn Fn(&AllowanceFields) -> bool| self.any(f).then_some(name);
        match item {
            Item::Network { name } => field("networks", &|a| {
                a.networks.iter().any(|n| n.as_str() == name)
            }),
            Item::Volume { name, rw } => {
                let wanted = if *rw { Mode::Rw } else { Mode::Ro };
                field("volumes", &|a| {
                    a.volumes
                        .iter()
                        .any(|v| v.name.as_str() == name && v.mode.admits(wanted))
                })
            }
            Item::Privileged => field("privileged", &|a| a.privileged),
            Item::Cap { name } => {
                let bare = caps::bare(name);
                field("cap_add", &|a| a.cap_add.iter().any(|c| c.as_str() == bare))
            }
            Item::GroupAdd { group } => field("group_add", &|a| {
                a.group_add.iter().any(|g| g.as_str() == group)
            }),
            Item::HostNetwork { .. } => field("host_network", &|a| a.host_network),
            Item::Namespace { namespace, .. } => field("host_namespaces", &|a| {
                a.host_namespaces.contains(namespace)
            }),
            Item::SecurityOpt { opt } => field("security_opt", &|a| {
                a.security_opt.iter().any(|o| o.as_str() == opt)
            }),
            Item::DeviceCgroupRule { rule } => field("device_cgroup_rules", &|a| {
                a.device_cgroup_rules.iter().any(|r| r.as_str() == rule)
            }),
            Item::Gpu { .. } => field("gpu", &|a| a.gpu),
            Item::Device { name } => {
                field("devices", &|a| a.devices.iter().any(|d| d.as_str() == name))
                    .or_else(|| field("gpu", &|a| a.gpu))
            }
            Item::Annotation { .. } => field("annotations", &|a| a.annotations),
            Item::LogDriver { driver, .. } => field("log_drivers", &|a| match driver {
                Some(d) => a.log_drivers.iter().any(|l| l.as_str() == d),
                // Options of the default driver: admitted with any driver
                // the allowance names.
                None => !a.log_drivers.is_empty(),
            }),
            Item::Oom { .. } => field("oom", &|a| a.oom),
            Item::VolumeDef {
                driver, fs_type, ..
            } => {
                let local = driver.as_deref().is_none_or(|d| d == "local");
                let kind = fs_type.as_deref().and_then(volume_driver);
                field("volume_drivers", &|a| {
                    local && kind.is_some_and(|k| a.volume_drivers.contains(&k))
                })
            }
            Item::NetworkDef { driver, .. } => {
                let kind = driver.as_deref().and_then(network_driver);
                field("network_drivers", &|a| {
                    kind.is_some_and(|k| a.network_drivers.contains(&k))
                })
            }
            Item::Bind { .. }
            | Item::BuildContext { .. }
            | Item::ContainerRef { .. }
            | Item::ForeignSecret { .. }
            | Item::SocketProxy { .. }
            | Item::UnknownKey { .. }
            | Item::Include { .. }
            | Item::TopLevel { .. } => None,
        }
    }
}

/// The allowance field that names items of `item`'s kind, whatever any
/// allowance lists: what the owner would add to admit it. `None` for an
/// item no field names (only the baseline holds those). A host path's field
/// is [`Tenant::bind`]'s to say.
fn field_named(item: &Item) -> Option<&'static str> {
    Some(match item {
        Item::Network { .. } => "networks",
        Item::Volume { .. } => "volumes",
        Item::Privileged => "privileged",
        Item::Cap { .. } => "cap_add",
        Item::GroupAdd { .. } => "group_add",
        Item::HostNetwork { .. } => "host_network",
        Item::Namespace { .. } => "host_namespaces",
        Item::SecurityOpt { .. } => "security_opt",
        Item::DeviceCgroupRule { .. } => "device_cgroup_rules",
        Item::Gpu { .. } => "gpu",
        Item::Device { .. } => "devices",
        Item::Annotation { .. } => "annotations",
        Item::LogDriver { .. } => "log_drivers",
        Item::Oom { .. } => "oom",
        Item::VolumeDef {
            driver, fs_type, ..
        } => {
            let local = driver.as_deref().is_none_or(|d| d == "local");
            let kind = fs_type.as_deref().and_then(volume_driver);
            return (local && kind.is_some()).then_some("volume_drivers");
        }
        Item::NetworkDef { driver, .. } => {
            return driver
                .as_deref()
                .and_then(network_driver)
                .map(|_| "network_drivers");
        }
        Item::Bind { .. }
        | Item::BuildContext { .. }
        | Item::ContainerRef { .. }
        | Item::ForeignSecret { .. }
        | Item::SocketProxy { .. }
        | Item::UnknownKey { .. }
        | Item::Include { .. }
        | Item::TopLevel { .. } => return None,
    })
}

/// The rule a finding names; `None` for an `InScope` one.
fn class_rule(c: &Class) -> Option<&BindRule> {
    match c {
        Class::Keep(r) | Class::Strict(r) | Class::OutOfScope { rule: r, .. } => Some(r),
        Class::InScope(_) => None,
    }
}

/// Whether a `binds` entry of `a` covers the host path in a mode that
/// admits the mount's.
fn binds_cover(
    a: &AllowanceFields,
    hp: &HostPath,
    lex: &NormPath,
    real: &NormPath,
    fs: &dyn HostFs,
) -> bool {
    let wanted = if writable(hp) { Mode::Rw } else { Mode::Ro };
    a.binds.iter().any(|b| {
        b.mode.admits(wanted)
            && NormPath::parse(b.source.as_str())
                .is_ok_and(|src| entry_matches(&HostPathEntry::Subtree(src), lex, real, fs))
    })
}

/// The mount kinds a container can write through.
fn writable(hp: &HostPath) -> bool {
    !hp.read_only
        && matches!(
            hp.kind,
            HostPathKind::VolumeBind
                | HostPathKind::VolumeDriverOpts
                | HostPathKind::VolumeExisting
        )
}

/// The compiled-in class an allowance names.
fn bind_class(c: BindClassName) -> BindClass {
    match c {
        BindClassName::Gpu => BindClass::Gpu,
        BindClassName::HostMetrics => BindClass::HostMetrics,
        BindClassName::HostLogs => BindClass::HostLogs,
        BindClassName::DockerState => BindClass::DockerState,
    }
}

/// The volume driver a `driver_opts.type` is.
fn volume_driver(t: &str) -> Option<VolumeDriverKind> {
    match t {
        "nfs" | "nfs4" => Some(VolumeDriverKind::Nfs),
        "cifs" | "smb3" => Some(VolumeDriverKind::Cifs),
        _ => None,
    }
}

/// The network driver a network definition names.
fn network_driver(d: &str) -> Option<NetworkDriverKind> {
    match d {
        "macvlan" => Some(NetworkDriverKind::Macvlan),
        "ipvlan" => Some(NetworkDriverKind::Ipvlan),
        _ => None,
    }
}

/// Whether a class covers a path: as written, by the path's real path, or by
/// one of the class's fixed paths' own real path.
fn class_matches(class: BindClass, lex: &NormPath, real: &NormPath, fs: &dyn HostFs) -> bool {
    if class.matches(lex) || class.matches(real) {
        return true;
    }
    class.fixed_paths().into_iter().any(|(p, subtree)| {
        let Ok(path) = NormPath::parse(p) else {
            return false;
        };
        let Ok(c) = fs.canonicalize(&path) else {
            return false;
        };
        if subtree {
            is_at_or_beneath(real, &c.real)
        } else {
            &c.real == real
        }
    })
}
