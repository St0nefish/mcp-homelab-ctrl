//! What the compose checks find, apart from what any caller is allowed.
//!
//! The bind check ([`super::bind`]), the content check ([`super::content`])
//! and the rendered-key walk ([`super::extract`]) judge a project without
//! reading node policy or the caller. Each finding is one [`Class`]:
//!
//! - [`Class::Keep`]: what cannot be judged at all (a path that does not
//!   resolve, an I/O error, a value compose interpolates from a `secrets/`
//!   file). Refused for every caller, admin included.
//! - [`Class::Strict`]: what the helper cannot vouch for between the check
//!   and the verb (a symlink, a remote `include`, an interpolated raw path,
//!   a file that is not regular, an unverified socket proxy). Refused for a
//!   tenant whatever it holds; admitted for an admin.
//! - [`Class::OutOfScope`]: what reaches outside the project, naming the
//!   [`Item`] it reaches and whether that item is [`elevated`]. Admitted for
//!   an admin; for a tenant only when its allowance (or the project's
//!   baseline) admits the item.
//! - [`Class::InScope`]: what the project may do on its own, with the rule
//!   that admits it. Admitted for every caller.
//!
//! Which class a refusal rule has is [`class_of`] (and [`floor_class`] for
//! the `floor:<id>` rules): one exhaustive table, so a new rule cannot be
//! added without choosing its class. A content finding that is refused
//! whatever is admitted (a `network_mode: service:` chain that names no
//! service or loops) is [`Class::Keep`] under its usual rule.
//!
//! The judge reports every finding a path crosses, in the order it reaches
//! them, not only the first ([`Judged::trail`]): an `OutOfScope` item a
//! caller is admitted to must not hide a `Strict` or `Keep` finding behind
//! it. [`Findings`] holds every [`Judged`], the `Keep` ones apart; the
//! deciders ([`super::decide`]) turn them into refusals for the caller.

use std::collections::BTreeMap;

use crate::baseline::item::{Item, elevated};
use crate::floor::FloorRule;
use crate::path::NormPath;
use crate::proto::docker_ops::{BindRule, FixedBindRule as Fixed, HostPathKind};

use super::extract::{HostPath, ServiceFacts};

/// The class a refusal rule has (a [`Class`] without its payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleClass {
    Keep,
    Strict,
    OutOfScope,
}

/// The class of every fixed rule. No wildcard arm: a new rule must be given
/// its class here.
pub const fn class_of(rule: Fixed) -> RuleClass {
    use RuleClass::{Keep, OutOfScope, Strict};
    match rule {
        // Nothing can judge these.
        Fixed::InvalidPath | Fixed::Io | Fixed::SecretsInterpolation => Keep,
        // Nothing the helper checked holds between the check and the verb.
        Fixed::RemoteInclude
        | Fixed::Interpolated
        | Fixed::Symlink
        | Fixed::NotRegularFile
        | Fixed::SocketProxyUnverified => Strict,
        // Outside the project directory, its secrets or its files.
        Fixed::ContainerRef
        | Fixed::ProjectDir
        | Fixed::ProjectFile
        | Fixed::SecretDir
        | Fixed::OtherProject
        | Fixed::ForeignSecret
        | Fixed::ScanLimit
        | Fixed::OutsideProject
        | Fixed::WritableContainsMount
        | Fixed::WritableContainsComposeFile
        | Fixed::NotAllowed
        | Fixed::SocketProxyWriteNotAllowed => OutOfScope,
        // Container capabilities and modes.
        Fixed::CapPrivileged
        | Fixed::CapAdd
        | Fixed::CapHostNetwork
        | Fixed::CapHostNamespace
        | Fixed::CapUnconfined
        | Fixed::CapDeviceCgroupRules
        | Fixed::CapGpu
        | Fixed::CapDevices
        | Fixed::CapGroupAdd
        | Fixed::CapAnnotations
        | Fixed::CapLogging
        | Fixed::CapOom
        | Fixed::CapImageMismatch
        | Fixed::CapImageUnverified => OutOfScope,
        // Keys, volumes, networks and containers that are not the project's.
        Fixed::UnjudgedKey
        | Fixed::VolumeDriver
        | Fixed::OtherProjectVolume
        | Fixed::UnownedVolume
        | Fixed::StaleContainer
        | Fixed::NetworkDriver
        | Fixed::OtherProjectNetwork
        | Fixed::UnownedNetwork => OutOfScope,
    }
}

/// The class of every `floor:<id>` bind rule. No wildcard arm. Only the
/// bind floors ([`crate::proto::docker_ops::is_bind_floor`]) are ever a bind
/// finding; the others are classed here so the match stays exhaustive.
pub const fn floor_class(rule: FloorRule) -> RuleClass {
    match rule {
        FloorRule::SnapshotDir
        | FloorRule::DockerSystem
        | FloorRule::RunSecrets
        | FloorRule::SecretDir
        | FloorRule::SecretName
        | FloorRule::SecretContent
        | FloorRule::PseudoFs
        | FloorRule::HelperIntegrity => RuleClass::OutOfScope,
    }
}

/// The class of any bind rule.
pub fn rule_class(rule: &BindRule) -> RuleClass {
    match rule {
        BindRule::Floor(f) => floor_class(*f),
        BindRule::Fixed(f) => class_of(*f),
    }
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Class {
    /// Refused for every caller.
    Keep(BindRule),
    /// Not vouched for between the check and the verb.
    Strict(BindRule),
    /// Outside the project: the item reached, the rule that names it, and
    /// [`elevated`] of the item.
    OutOfScope {
        item: Item,
        rule: BindRule,
        elevated: bool,
    },
    /// Inside the project, admitted by the rule named.
    InScope(String),
}

impl Class {
    /// The class [`rule_class`] gives `rule`; `item` is what an
    /// `OutOfScope` one reaches.
    pub fn of(rule: impl Into<BindRule>, item: Item) -> Class {
        let rule = rule.into();
        match rule_class(&rule) {
            RuleClass::Keep => Class::Keep(rule),
            RuleClass::Strict => Class::Strict(rule),
            RuleClass::OutOfScope => Class::out_of_scope(item, rule),
        }
    }

    /// An `OutOfScope` finding, its `elevated` from [`elevated`].
    pub fn out_of_scope(item: Item, rule: impl Into<BindRule>) -> Class {
        Class::OutOfScope {
            elevated: elevated(&item),
            item,
            rule: rule.into(),
        }
    }

    /// The refusal rule, `None` for `InScope`.
    pub fn rule(&self) -> Option<&BindRule> {
        match self {
            Class::Keep(r) | Class::Strict(r) | Class::OutOfScope { rule: r, .. } => Some(r),
            Class::InScope(_) => None,
        }
    }

    pub fn is_keep(&self) -> bool {
        matches!(self, Class::Keep(_))
    }
}

/// What a finding came from, for the deciders that need more than its
/// class: a host path (with its lexical and real path when they resolved),
/// a service capability, volume or network, a rendered key or volume driver
/// the judge does not know, or the socket-proxy note reported beside a
/// refused mount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    Bind {
        hp: HostPath,
        resolved: Option<(NormPath, NormPath)>,
    },
    Content,
    Fixed,
    /// Reported only when a mount of the same service is refused.
    UnverifiedProxy,
}

/// One judged entry: a host path, a capability, a volume, a network or a
/// key, with its findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    pub service: Option<String>,
    pub kind: HostPathKind,
    /// The entry as reported (`host_paths[].path`).
    pub path: String,
    pub read_only: bool,
    /// Every finding, in the order the judge reached it: the `OutOfScope`
    /// ones it crossed, then where it stopped (a `Keep` or `Strict`, an
    /// `InScope`, or a last `OutOfScope`). Never empty.
    trail: Vec<Class>,
    /// For a service mount: the trail when the mount is admitted as one that
    /// may hold secrets (the ancestor half of rule 3, the scan of rule 4,
    /// the other projects' `secrets/` check and rule 8 skipped); `None`
    /// otherwise.
    wide: Option<Vec<Class>>,
    origin: Origin,
}

impl Judged {
    /// An entry with one finding.
    pub fn one(
        service: Option<String>,
        kind: HostPathKind,
        path: String,
        read_only: bool,
        class: Class,
        origin: Origin,
    ) -> Self {
        Self::with_trail(service, kind, path, read_only, vec![class], None, origin)
    }

    /// An entry with its whole trail (never empty) and the wide one.
    pub fn with_trail(
        service: Option<String>,
        kind: HostPathKind,
        path: String,
        read_only: bool,
        trail: Vec<Class>,
        wide: Option<Vec<Class>>,
        origin: Origin,
    ) -> Self {
        assert!(!trail.is_empty(), "a judged entry has a finding");
        Self {
            service,
            kind,
            path,
            read_only,
            trail,
            wide,
            origin,
        }
    }

    /// The first finding.
    pub fn class(&self) -> &Class {
        &self.trail[0]
    }

    pub fn trail(&self) -> &[Class] {
        &self.trail
    }

    pub fn wide(&self) -> Option<&[Class]> {
        self.wide.as_deref()
    }

    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// A `Keep` finding stands whatever is admitted: it is on the trail and
    /// on the wide trail, when there is one.
    fn is_keep(&self) -> bool {
        let keeps = |t: &[Class]| t.iter().any(Class::is_keep);
        keeps(&self.trail) && self.wide.as_deref().is_none_or(keeps)
    }
}

/// What a service's image is, for the tenant decider's `image` pin gate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageFacts {
    /// The image the project names (the name the helper pinned from).
    pub named: Option<String>,
    /// The service has a `build` section.
    pub build: bool,
    /// [`super::image::qualifies`].
    pub qualifies: bool,
}

impl ImageFacts {
    /// What `f` (with the run's pins applied) says of its image.
    pub fn of(f: &ServiceFacts) -> Self {
        Self {
            named: f.image_pinned.clone().or_else(|| f.image.clone()),
            build: f.build,
            qualifies: super::image::qualifies(f),
        }
    }

    /// Every service's.
    pub fn all(facts: &BTreeMap<String, ServiceFacts>) -> BTreeMap<String, Self> {
        facts
            .iter()
            .map(|(svc, f)| (svc.clone(), Self::of(f)))
            .collect()
    }
}

/// Every judged entry of a check, in report order, the `Keep` ones apart.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Findings {
    /// `(report position, entry)`, each list in position order.
    keep: Vec<(usize, Judged)>,
    rest: Vec<(usize, Judged)>,
    images: BTreeMap<String, ImageFacts>,
}

impl Findings {
    /// Split `all` (in report order) into the `Keep` entries and the rest.
    pub fn new(all: Vec<Judged>) -> Self {
        let mut f = Self::default();
        f.extend(all);
        f
    }

    /// Append entries after those already held.
    pub fn extend(&mut self, more: impl IntoIterator<Item = Judged>) {
        let start = self.keep.len() + self.rest.len();
        for (at, j) in (start..).zip(more) {
            if j.is_keep() {
                self.keep.push((at, j));
            } else {
                self.rest.push((at, j));
            }
        }
    }

    /// Record each service's image facts.
    pub fn with_images(mut self, images: BTreeMap<String, ImageFacts>) -> Self {
        self.images = images;
        self
    }

    /// The entries refused for every caller.
    pub fn keep(&self) -> impl Iterator<Item = &Judged> {
        self.keep.iter().map(|(_, j)| j)
    }

    /// Every other entry.
    pub fn rest(&self) -> impl Iterator<Item = &Judged> {
        self.rest.iter().map(|(_, j)| j)
    }

    /// The entries refused for every caller, with their report positions.
    pub(super) fn keep_entries(&self) -> &[(usize, Judged)] {
        &self.keep
    }

    /// Every other entry, with its report position.
    pub(super) fn rest_entries(&self) -> &[(usize, Judged)] {
        &self.rest
    }

    pub fn images(&self) -> &BTreeMap<String, ImageFacts> {
        &self.images
    }

    pub fn is_empty(&self) -> bool {
        self.keep.is_empty() && self.rest.is_empty()
    }

    /// Every entry, in report order.
    pub fn ordered(&self) -> Vec<&Judged> {
        let mut all: Vec<&(usize, Judged)> = self.keep.iter().chain(&self.rest).collect();
        all.sort_by_key(|(at, _)| *at);
        all.into_iter().map(|(_, j)| j).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every rule, by its class.
    #[test]
    fn every_rule_has_its_class() {
        use RuleClass::{Keep, OutOfScope, Strict};
        let table: &[(Fixed, RuleClass)] = &[
            (Fixed::ProjectDir, OutOfScope),
            (Fixed::ProjectFile, OutOfScope),
            (Fixed::SecretDir, OutOfScope),
            (Fixed::OtherProject, OutOfScope),
            (Fixed::ForeignSecret, OutOfScope),
            (Fixed::ScanLimit, OutOfScope),
            (Fixed::Symlink, Strict),
            (Fixed::NotRegularFile, Strict),
            (Fixed::Interpolated, Strict),
            (Fixed::SecretsInterpolation, Keep),
            (Fixed::OutsideProject, OutOfScope),
            (Fixed::WritableContainsMount, OutOfScope),
            (Fixed::WritableContainsComposeFile, OutOfScope),
            (Fixed::RemoteInclude, Strict),
            (Fixed::ContainerRef, OutOfScope),
            (Fixed::NotAllowed, OutOfScope),
            (Fixed::SocketProxyWriteNotAllowed, OutOfScope),
            (Fixed::InvalidPath, Keep),
            (Fixed::Io, Keep),
            (Fixed::CapPrivileged, OutOfScope),
            (Fixed::CapAdd, OutOfScope),
            (Fixed::CapHostNetwork, OutOfScope),
            (Fixed::CapHostNamespace, OutOfScope),
            (Fixed::CapUnconfined, OutOfScope),
            (Fixed::CapDeviceCgroupRules, OutOfScope),
            (Fixed::CapGpu, OutOfScope),
            (Fixed::CapDevices, OutOfScope),
            (Fixed::CapGroupAdd, OutOfScope),
            (Fixed::CapAnnotations, OutOfScope),
            (Fixed::CapLogging, OutOfScope),
            (Fixed::CapOom, OutOfScope),
            (Fixed::CapImageMismatch, OutOfScope),
            (Fixed::CapImageUnverified, OutOfScope),
            (Fixed::SocketProxyUnverified, Strict),
            (Fixed::UnjudgedKey, OutOfScope),
            (Fixed::VolumeDriver, OutOfScope),
            (Fixed::OtherProjectVolume, OutOfScope),
            (Fixed::UnownedVolume, OutOfScope),
            (Fixed::StaleContainer, OutOfScope),
            (Fixed::NetworkDriver, OutOfScope),
            (Fixed::OtherProjectNetwork, OutOfScope),
            (Fixed::UnownedNetwork, OutOfScope),
        ];
        assert_eq!(
            table.len(),
            Fixed::ALL.len(),
            "the table names every rule once"
        );
        for r in Fixed::ALL {
            let want = table
                .iter()
                .find(|(t, _)| t == r)
                .unwrap_or_else(|| panic!("{} is not in the table", r.id()))
                .1;
            assert_eq!(class_of(*r), want, "{}", r.id());
            assert_eq!(rule_class(&BindRule::Fixed(*r)), want, "{}", r.id());
        }
        assert_eq!(FloorRule::ALL.len(), 8);
        for f in FloorRule::ALL {
            assert_eq!(floor_class(*f), OutOfScope, "floor:{}", f.id());
            assert_eq!(rule_class(&BindRule::Floor(*f)), OutOfScope);
        }
    }

    /// `Class::of` follows the table, and an `OutOfScope` one carries its
    /// item's `elevated`.
    #[test]
    fn a_class_follows_the_table() {
        let item = || Item::Privileged;
        assert_eq!(Class::of(Fixed::Io, item()), Class::Keep(Fixed::Io.into()));
        assert_eq!(
            Class::of(Fixed::Symlink, item()),
            Class::Strict(Fixed::Symlink.into())
        );
        assert_eq!(
            Class::of(Fixed::CapPrivileged, item()),
            Class::OutOfScope {
                item: Item::Privileged,
                rule: Fixed::CapPrivileged.into(),
                elevated: true
            }
        );
        let net = Class::of(Fixed::UnownedNetwork, Item::Network { name: "lan".into() });
        assert!(matches!(
            net,
            Class::OutOfScope {
                elevated: false,
                ..
            }
        ));
        assert_eq!(Class::InScope("project_local".into()).rule(), None);
    }

    fn judged(trail: Vec<Class>, wide: Option<Vec<Class>>) -> Judged {
        Judged::with_trail(
            None,
            HostPathKind::VolumeBind,
            "/x".into(),
            false,
            trail,
            wide,
            Origin::Fixed,
        )
    }

    /// The constructor splits off the entries a `Keep` finding stands on,
    /// on every trail; report order is kept.
    #[test]
    fn findings_split_keep_from_rest() {
        let keep = Class::Keep(Fixed::Io.into());
        let oos = Class::out_of_scope(
            Item::Bind {
                source: "/x".into(),
                rw: true,
            },
            Fixed::NotAllowed,
        );
        let ok = Class::InScope("project_local".into());
        let f = Findings::new(vec![
            judged(vec![ok.clone()], None),
            judged(vec![oos.clone(), keep.clone()], None),
            judged(vec![keep.clone()], Some(vec![ok.clone()])),
            judged(vec![keep.clone()], Some(vec![keep.clone()])),
        ]);
        assert_eq!(f.keep().count(), 2);
        assert_eq!(f.rest().count(), 2);
        let order: Vec<&Class> = f.ordered().iter().map(|j| j.class()).collect();
        assert_eq!(order, [&ok, &oos, &keep, &keep]);
    }
}
