//! The node policy's verdicts on a compose check's [`Findings`]: the same
//! for every caller.
//!
//! [`LegacyDecider`] gives every judged entry the verdict the node policy
//! gives it: the `bind` section (`allow`, `classes`, `profiles` and their
//! grants, `write_proxies`) for host paths, and the `compose` section
//! (`grants`, their `image` pin, `networks`) for capabilities, volumes and
//! networks. It walks each entry's findings in the order the judge reached
//! them and stops at the first one the policy does not admit, so the first
//! refusal of a path is the one reported, as the checks have always
//! reported it:
//!
//! - `Keep` and `Strict` are refused;
//! - an `OutOfScope` host-path finding is refused, but for `floor:docker_system`
//!   on a read-only mount of docker's image or container state that a
//!   `docker_state` profile granted to the `project/service` covers;
//! - a path's last `OutOfScope` finding (`not_allowed`,
//!   `socket_proxy_write_not_allowed`) is rule 7: `bind_allow`, the
//!   write-tier proxy opt-in, a class, a profile; else the refusal;
//! - a mount a `contains_secrets` profile granted to the `project/service`
//!   covers is judged by its wide trail ([`Judged::wide`]), and admitted as
//!   that profile;
//! - a capability, volume or network is admitted by the service's grant
//!   (`compose_grant`, under the grant's `image` pin), a network also by
//!   `compose.networks` (`compose_network`);
//! - `socket_proxy_unverified` is reported only beside a refused mount of
//!   the same service.

use std::collections::BTreeMap;

use crate::baseline::item::Item;
use crate::floor::FloorRule;
use crate::path::NormPath;
use crate::policy::caps;
use crate::policy::classes::BindClass;
use crate::policy::schema::{CapGrant, GrantKey};
use crate::policy::{
    Bind, Compose, HostPathEntry, Policy, Profile, is_at_or_beneath, is_docker_state_path,
};
use crate::proto::docker_ops::{BindRule, FixedBindRule as Fixed, HostPathKind, HostPathReport};
use crate::proto::role::NamespaceKind;
use crate::proto::types::{ProfileName, ProjectName, ServiceName};

use super::bind::entry_matches;
use super::content::{GRANTED, NODE_NETWORK};
use super::extract::HostPath;
use super::hostfs::HostFs;
use super::judge::{Class, Findings, ImageFacts, Judged, Origin};

/// The node policy, deciding for every caller alike.
pub struct LegacyDecider<'a> {
    bind: &'a Bind,
    compose: &'a Compose,
    project: &'a ProjectName,
    fs: &'a dyn HostFs,
}

impl<'a> LegacyDecider<'a> {
    pub fn new(policy: &'a Policy, project: &'a ProjectName, fs: &'a dyn HostFs) -> Self {
        Self::with(policy.bind(), policy.compose(), project, fs)
    }

    pub fn with(
        bind: &'a Bind,
        compose: &'a Compose,
        project: &'a ProjectName,
        fs: &'a dyn HostFs,
    ) -> Self {
        Self {
            bind,
            compose,
            project,
            fs,
        }
    }

    /// Every entry's verdict, in report order.
    pub fn decide(&self, findings: &Findings) -> Vec<HostPathReport> {
        let mut out: Vec<HostPathReport> = Vec::new();
        for j in findings.ordered() {
            let verdict = match j.origin() {
                Origin::Bind { hp, resolved } => self.bind_verdict(j, hp, resolved.as_ref()),
                Origin::Content => self.content_verdict(j, findings.images()),
                Origin::Fixed => refused(j.class()),
                Origin::UnverifiedProxy => {
                    let refused_mount = out
                        .iter()
                        .any(|r| r.service == j.service && !r.allowed && r.kind.is_mount());
                    if !refused_mount {
                        continue;
                    }
                    refused(j.class())
                }
            };
            let (allowed, rule) = match verdict {
                Ok(r) => (true, r),
                Err(r) => (false, r.id()),
            };
            out.push(HostPathReport {
                service: j.service.clone(),
                kind: j.kind,
                path: j.path.clone(),
                read_only: j.read_only,
                allowed,
                rule,
            });
        }
        out
    }

    /// A host path's verdict: its trail (the wide one under a
    /// `contains_secrets` profile) walked to the first finding the policy
    /// does not admit.
    fn bind_verdict(
        &self,
        j: &Judged,
        hp: &HostPath,
        resolved: Option<&(NormPath, NormPath)>,
    ) -> Result<String, BindRule> {
        let (whole, state) = match resolved {
            Some((lex, real)) => {
                let state = if is_docker_state_path(lex) && is_docker_state_path(real) {
                    self.service_profile(hp, (lex, real), |p| p.docker_state)
                } else {
                    None
                };
                let whole = self.service_profile(hp, (lex, real), |p| p.contains_secrets);
                (whole, state)
            }
            None => (None, None),
        };
        let trail = match (whole, j.wide()) {
            (Some(_), Some(wide)) => wide,
            _ => j.trail(),
        };
        let mut allowed: Option<String> = None;
        for c in trail {
            match c {
                Class::Keep(r) | Class::Strict(r) => return Err(r.clone()),
                Class::OutOfScope {
                    rule: BindRule::Floor(FloorRule::DockerSystem),
                    ..
                } if state.is_some() => {}
                Class::OutOfScope {
                    rule: BindRule::Fixed(Fixed::NotAllowed | Fixed::SocketProxyWriteNotAllowed),
                    ..
                }
                | Class::InScope(_) => {
                    allowed = Some(self.rule7(c, hp, resolved, whole.or(state))?);
                }
                Class::OutOfScope { rule, .. } => return Err(rule.clone()),
            }
        }
        allowed.ok_or_else(|| Fixed::NotAllowed.into())
    }

    /// Rule 7, for where the judge ended a path (`end`): a `docker_state` or
    /// `contains_secrets` profile (`profile`), then what the project may
    /// use on its own, `bind_allow`, a vetted proxy's socket, the classes,
    /// the profiles that apply.
    fn rule7(
        &self,
        end: &Class,
        hp: &HostPath,
        resolved: Option<&(NormPath, NormPath)>,
        profile: Option<&ProfileName>,
    ) -> Result<String, BindRule> {
        use HostPathKind as K;
        if let Class::InScope(r) = end
            && r == "secrets_delivery"
        {
            return Ok(r.clone());
        }
        if let Some(name) = profile {
            return Ok(format!("profile:{name}"));
        }
        if let Class::InScope(r) = end
            && r == "project_local"
        {
            return Ok(r.clone());
        }
        let Some((lex, real)) = resolved else {
            return Err(Fixed::NotAllowed.into());
        };
        let kind = hp.kind;
        if kind != K::Device && self.bind.allow.iter().any(|a| is_at_or_beneath(real, a)) {
            return Ok("bind_allow".into());
        }
        if let Class::InScope(r) = end {
            return Ok(r.clone());
        }
        let mut proxy_refused = false;
        if matches!(
            end.rule(),
            Some(BindRule::Fixed(Fixed::SocketProxyWriteNotAllowed))
        ) {
            let opted_in = hp
                .service
                .as_deref()
                .and_then(|s| ServiceName::parse(s).ok())
                .is_some_and(|s| self.bind.write_proxy_allowed(self.project, &s));
            if opted_in {
                return Ok("socket_proxy:write".into());
            }
            proxy_refused = true;
        }
        let mut ro_needed: Option<String> = None;
        for class in &self.bind.classes {
            let applies = if class.is_device() {
                kind == K::Device
            } else {
                kind.is_mount() && kind != K::Device
            };
            if !applies || !class_matches(*class, lex, real, self.fs) {
                continue;
            }
            if class.read_only() && !hp.read_only {
                ro_needed.get_or_insert_with(|| class.to_string());
                continue;
            }
            return Ok(format!("class:{class}"));
        }
        for name in applicable_profiles(self.bind, self.project, hp.service.as_deref()) {
            let Some(profile) = self.bind.profiles.get(name) else {
                continue;
            };
            let entries: &[HostPathEntry] = if kind == K::Device {
                &profile.devices
            } else {
                &profile.sources
            };
            if !entries.iter().any(|e| entry_matches(e, lex, real, self.fs)) {
                continue;
            }
            if profile.read_only && kind.is_mount() && !hp.read_only {
                ro_needed.get_or_insert_with(|| name.to_string());
                continue;
            }
            return Ok(format!("profile:{name}"));
        }
        if proxy_refused {
            return Err(Fixed::SocketProxyWriteNotAllowed.into());
        }
        if let Some(name) = ro_needed {
            return Err(BindRule::ReadOnlyRequired(name));
        }
        Err(Fixed::NotAllowed.into())
    }

    /// The profile of the kind `which` picks (`contains_secrets`,
    /// `docker_state`) that admits this non-device mount, granted to the
    /// `project/service` (never global, never a bare project: the policy
    /// load refuses those, and this looks at service grants only). A
    /// `read_only` profile admits a read-only mount only; a profile that is
    /// not admits either (the policy load makes every `docker_state`
    /// profile `read_only`).
    fn service_profile(
        &self,
        hp: &HostPath,
        (lex, real): (&NormPath, &NormPath),
        which: fn(&Profile) -> bool,
    ) -> Option<&'a ProfileName> {
        if !(hp.kind.is_mount() && hp.kind != HostPathKind::Device) {
            return None;
        }
        let service = hp
            .service
            .as_deref()
            .and_then(|s| ServiceName::parse(s).ok())?;
        let bind = self.bind;
        bind.grants
            .iter()
            .filter(
                |(k, _)| matches!(k, GrantKey::Service(p, s) if p == self.project && *s == service),
            )
            .flat_map(|(_, names)| names)
            .find(|n| {
                bind.profiles.get(*n).is_some_and(|p| {
                    which(p)
                        && (hp.read_only || !p.read_only)
                        && p.sources
                            .iter()
                            .any(|e| entry_matches(e, lex, real, self.fs))
                })
            })
    }

    /// A capability's, volume's or network's verdict: the service's grant
    /// (`compose_grant`) under its `image` pin, a network also the node's
    /// `compose.networks` (`compose_network`).
    fn content_verdict(
        &self,
        j: &Judged,
        images: &BTreeMap<String, ImageFacts>,
    ) -> Result<String, BindRule> {
        let (item, rule) = match j.class() {
            Class::OutOfScope { item, rule, .. } => (item, rule),
            other => return refused(other),
        };
        let svc = j.service.as_deref().unwrap_or_default();
        let grant = ServiceName::parse(svc)
            .ok()
            .and_then(|s| self.compose.grant(self.project, &s));
        let none_facts = ImageFacts::default();
        let image = images.get(svc).unwrap_or(&none_facts);
        let covered = match item {
            Item::Network { name } => {
                if self.compose.networks().contains(name) {
                    return Ok(NODE_NETWORK.to_string());
                }
                grant.is_some_and(|g| g.networks.contains(name))
            }
            Item::Volume { name, .. } => grant.is_some_and(|g| g.volumes.contains(name)),
            other => covered(other, grant.unwrap_or(&CapGrant::default())),
        };
        match (covered, image_gate(grant, image)) {
            (true, Ok(())) => Ok(GRANTED.to_string()),
            (true, Err(r)) => Err(r.into()),
            (false, _) => Err(rule.clone()),
        }
    }
}

/// The refusal a finding is; an `InScope` one is admitted by its rule.
fn refused(c: &Class) -> Result<String, BindRule> {
    match c {
        Class::InScope(r) => Ok(r.clone()),
        other => Err(other.rule().cloned().unwrap_or(Fixed::NotAllowed.into())),
    }
}

/// Whether a grant covers a capability item: `cap_add` by its name as
/// docker reads it (any case, with or without `CAP_`), devices by `gpu` or
/// their name in `devices`, every other item by its flag.
fn covered(item: &Item, g: &CapGrant) -> bool {
    match item {
        Item::Privileged => g.privileged,
        Item::Cap { name } => g.cap_add.contains(&caps::bare(name)),
        Item::HostNetwork { .. } => g.host_network,
        Item::Namespace { namespace, .. } => match namespace {
            NamespaceKind::Pid => g.host_pid,
            NamespaceKind::Ipc => g.host_ipc,
            NamespaceKind::Uts => g.host_uts,
            NamespaceKind::Cgroup => g.host_cgroup,
            NamespaceKind::Userns => g.host_userns,
        },
        Item::SecurityOpt { .. } => g.unconfined,
        Item::DeviceCgroupRule { .. } => g.device_cgroup_rules,
        Item::Gpu { .. } => g.gpu,
        Item::Device { name } => g.gpu || g.devices.contains(name),
        Item::GroupAdd { group } => g.group_add.contains(group),
        Item::Annotation { .. } => g.annotations,
        Item::LogDriver { .. } => g.logging,
        Item::Oom { .. } => g.oom,
        Item::Bind { .. }
        | Item::ContainerRef { .. }
        | Item::BuildContext { .. }
        | Item::ForeignSecret { .. }
        | Item::Volume { .. }
        | Item::Network { .. }
        | Item::SocketProxy { .. }
        | Item::UnknownKey { .. }
        | Item::Include { .. }
        | Item::NetworkDef { .. }
        | Item::VolumeDef { .. }
        | Item::TopLevel { .. } => false,
    }
}

/// Whether a grant's `image` pin lets it admit anything for this service:
/// no pin; or the image the project names equals the pin (the name the
/// helper pinned from, when it pinned the service), the service builds
/// nothing, and the image qualifies ([`super::image::qualifies`]), since a
/// tag is a name any local build or tag can take. `Err` is the refusal of
/// every item the grant would admit.
fn image_gate(grant: Option<&CapGrant>, f: &ImageFacts) -> Result<(), Fixed> {
    let Some(pin) = grant.and_then(|g| g.image.as_deref()) else {
        return Ok(());
    };
    if f.build || f.named.as_deref() != Some(pin) {
        return Err(Fixed::CapImageMismatch);
    }
    if f.qualifies {
        Ok(())
    } else {
        Err(Fixed::CapImageUnverified)
    }
}

/// The profiles that apply to `service` of `project` (§10.3).
fn applicable_profiles<'b>(
    bind: &'b Bind,
    project: &ProjectName,
    service: Option<&str>,
) -> Vec<&'b ProfileName> {
    let mut out: Vec<&ProfileName> = bind.global_profiles.iter().collect();
    for (key, profiles) in &bind.grants {
        let applies = match key {
            GrantKey::Project(p) => p == project,
            GrantKey::Service(p, s) => {
                p == project
                    && service
                        .and_then(|s| ServiceName::parse(s).ok())
                        .is_some_and(|svc| &svc == s)
            }
        };
        if applies {
            out.extend(profiles.iter());
        }
    }
    out.sort();
    out.dedup();
    out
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

/// The bind check judged and decided, as the tests read it.
#[cfg(test)]
pub fn bind_check(
    scope: &super::bind::Scope<'_>,
    bind: &Bind,
    paths: &[HostPath],
    fs: &dyn HostFs,
) -> Vec<HostPathReport> {
    bind_check_with(scope, bind, paths, &BTreeMap::new(), fs)
}

/// As [`bind_check`], with service facts.
#[cfg(test)]
pub fn bind_check_with(
    scope: &super::bind::Scope<'_>,
    bind: &Bind,
    paths: &[HostPath],
    facts: &BTreeMap<String, super::extract::ServiceFacts>,
    fs: &dyn HostFs,
) -> Vec<HostPathReport> {
    let compose = Compose::default();
    let findings = Findings::new(super::bind::check_with(scope, paths, facts, fs));
    LegacyDecider::with(bind, &compose, scope.project, fs).decide(&findings)
}

/// The content check judged and decided, as the tests read it.
#[cfg(test)]
pub fn content_check(
    project: &ProjectName,
    compose: &Compose,
    facts: &BTreeMap<String, super::extract::ServiceFacts>,
) -> Vec<HostPathReport> {
    let findings = Findings::new(super::content::check(facts)).with_images(ImageFacts::all(facts));
    content_decide(project, compose, &findings)
}

/// The foreign volumes judged and decided, as the tests read them.
#[cfg(test)]
pub fn content_volumes(
    project: &ProjectName,
    compose: &Compose,
    facts: &BTreeMap<String, super::extract::ServiceFacts>,
    foreign: &[super::content::ForeignVolume],
) -> Vec<HostPathReport> {
    let findings =
        Findings::new(super::content::volumes(foreign)).with_images(ImageFacts::all(facts));
    content_decide(project, compose, &findings)
}

#[cfg(test)]
fn content_decide(
    project: &ProjectName,
    compose: &Compose,
    findings: &Findings,
) -> Vec<HostPathReport> {
    let bind = Bind::default();
    LegacyDecider::with(&bind, compose, project, &super::hostfs::RealHostFs).decide(findings)
}
