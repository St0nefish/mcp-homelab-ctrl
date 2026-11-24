//! The caller role an authorized action runs for, built from the
//! authorization decision and nothing else.
//!
//! [`caller_for`] is called by `HomelabServer::authorize`, with the subject
//! the witness ([`crate::authz::Authorized`]) is made for, and by
//! `HomelabServer::drift_scope` and `HomelabServer::standards_listed`, for
//! each project a list gate keeps (one project at a time), so a helper
//! request carries the role of the call that was authorized:
//!
//! - an operator is the owner: [`CallerRole::Admin`];
//! - a grant is a tenant whose allowance is resolved here
//!   ([`resolve_allowance`]): the `compose` allowance of every rule that
//!   covers the subject's project, whatever ops the rule lists (the
//!   allowance is about the project's content), each rule its own entry
//!   for the rule's `services` (a container rule: its container's compose
//!   service), with `server.yaml` `shared` for the node an entry for every
//!   service. Entries are never merged: the helper judges each alone. Its
//!   `exec_privileged` is set when a covering rule listing `docker.exec`,
//!   `docker.copy_in`, `compose.oneshot` or `compose.job` sets it. Its
//!   `trusted` is set when the owner lists every project of the call in
//!   `server.yaml` `trusted_projects`, unexpired; the server keeps that
//!   entry's end beside it for the refusal summary.
//!
//! The projects of the wire role are the call's own, set where each
//! helper request is built (`hlctrl_core::caller::CallerRole::role_for`).
//! A subject in no project (a dataset, a node, the global scope) gets no
//! allowance: it has no compose content to judge.
//!
//! Nothing else in this crate puts an allowance into a role: a test checks
//! that `TenantAllowance::new` and `Role::Tenant` appear here only.

use std::collections::BTreeSet;

use hlctrl_core::caller::{CallerRole, TenantAllowance};
use hlctrl_core::op_target::OpTarget;
use hlctrl_core::types::ServiceMatch;
use hlctrl_priv::proto::role::{Allowance, AllowanceEntry, AllowanceFields};
use hlctrl_priv::proto::types::ServiceName;
use jiff::Timestamp;

use crate::grants::{GrantSpec, Target};
use crate::policy::PolicyConfig;
use crate::principal::Principal;

/// One compose project a subject concerns: its node, name and policy root
/// (when known).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ProjectKey {
    pub node: String,
    pub project: String,
    pub root: Option<String>,
}

/// The projects `targets` concern: a project, a container's project, a
/// path's project, and for a path in no project yet reached through a
/// root, the project its first component would name there.
pub(crate) fn project_keys(targets: &[OpTarget]) -> BTreeSet<ProjectKey> {
    targets
        .iter()
        .filter_map(|t| match t {
            OpTarget::Project {
                node,
                project,
                root,
            }
            | OpTarget::Container {
                node,
                project,
                root,
                ..
            }
            | OpTarget::Path {
                node,
                project: Some(project),
                root,
                ..
            } => Some(ProjectKey {
                node: node.clone(),
                project: project.clone(),
                root: root.clone(),
            }),
            OpTarget::Path {
                node,
                project: None,
                root: Some(root),
                rel_in_root: Some(rel),
                ..
            } => rel
                .split('/')
                .next()
                .filter(|first| !first.is_empty() && *first != ".")
                .map(|first| ProjectKey {
                    node: node.clone(),
                    project: first.to_string(),
                    root: Some(root.clone()),
                }),
            _ => None,
        })
        .collect()
}

/// The role an action authorized for `principal` on a subject resolving to
/// `targets` (with `containers`, the containers it resolved) runs for.
pub(crate) fn caller_for(
    principal: &Principal,
    targets: &[OpTarget],
    containers: &[&ServiceMatch],
    policy: &PolicyConfig,
) -> CallerRole {
    match principal {
        Principal::Operator { .. } => CallerRole::Admin,
        Principal::Grant(g) => {
            let keys = project_keys(targets);
            let now = Timestamp::now();
            let allowance = resolve_allowance(&g.spec, &keys, containers, policy, now);
            if allowance.is_empty() {
                CallerRole::Tenant(TenantAllowance::none())
            } else {
                let until = trusted_for(&keys, policy, now)
                    .flatten()
                    .map(|u| u.to_string());
                CallerRole::Tenant(TenantAllowance::new(allowance).trusted_until(until))
            }
        }
    }
}

/// Whether every project of `keys` (at least one) is in trusted mode at
/// `now` (`server.yaml` `trusted_projects`, keyed by node and project):
/// `Some` with the earliest end among their entries (`None` inside: none
/// ends), else `None`. One bool reaches the helper for the whole call, so a
/// call spanning a trusted and an untrusted project is not trusted.
fn trusted_for(
    keys: &BTreeSet<ProjectKey>,
    policy: &PolicyConfig,
    now: Timestamp,
) -> Option<Option<Timestamp>> {
    if keys.is_empty() {
        return None;
    }
    let mut end: Option<Timestamp> = None;
    for k in keys {
        let t = policy.trusted(&k.node, &k.project, now)?;
        if let Some(u) = t.until {
            end = Some(end.map_or(u, |e| e.min(u)));
        }
    }
    Some(end)
}

/// The helper's service name for a grant's, or for a container's compose
/// service. Validated when the spec was written; a name that still does
/// not parse adds nothing.
fn service_key(name: &str) -> Option<ServiceName> {
    ServiceName::parse(name).ok()
}

/// One entry per allowance: `fields` for `services` (empty: every service),
/// unless an equal entry is already there or it allows nothing.
fn push(out: &mut Allowance, services: Vec<ServiceName>, fields: &AllowanceFields) {
    if fields.is_empty() {
        return;
    }
    let entry = AllowanceEntry::services(services, fields.clone());
    if !out.entries.contains(&entry) {
        out.entries.push(entry);
    }
}

/// The allowance of a tenant holding `spec`, for a call concerning the
/// projects `keys` and the containers `containers`: one entry per source,
/// never merged, so the helper judges each on its own and one rule's flags
/// (`image`, `secret_mounts`) never reach another rule's items:
///
/// - every rule (other than a container rule) whose target covers one of
///   the projects (a node rule on its node, a root rule on its root, the
///   project's rule; [`Target::covers`]) gives an entry of its `compose`
///   fields, for its `services` (none: every service);
/// - a container rule covering one of `containers` gives an entry for that
///   container's compose service;
/// - `shared` for each node of `keys` gives an entry for every service;
/// - `exec_privileged` is set when one of those rules lists an exec op and
///   sets it;
/// - `trusted` is set when every project of `keys` is in trusted mode at
///   `now` (`server.yaml` `trusted_projects`, [`PolicyConfig::trusted`]):
///   the owner's setting, which no grant field reaches.
///
/// A rule only counts when at least one of its ops takes effect (a stored
/// node rule whose every op refuses one counts for nothing). No project:
/// nothing. Equal entries are given once; more than the helper takes
/// ([`ROLE_LIST_MAX`](hlctrl_priv::proto::role::ROLE_LIST_MAX)) make it refuse the request (`schema`), failing closed.
pub(crate) fn resolve_allowance(
    spec: &GrantSpec,
    keys: &BTreeSet<ProjectKey>,
    containers: &[&ServiceMatch],
    policy: &PolicyConfig,
    now: Timestamp,
) -> Allowance {
    let mut out = Allowance::default();
    if keys.is_empty() {
        return out;
    }
    out.trusted = trusted_for(keys, policy, now).is_some();
    let live = || spec.rules().iter().filter(|r| r.takes_effect_somewhere());
    for rule in live().filter(|r| !matches!(r.target, Target::Container { .. })) {
        let covers = keys.iter().any(|key| {
            rule.target.covers(&OpTarget::Project {
                node: key.node.clone(),
                project: key.project.clone(),
                root: key.root.clone(),
            })
        });
        if !covers {
            continue;
        }
        out.exec_privileged |= rule.exec_privileged && rule.lists_exec();
        let Some(c) = &rule.compose else { continue };
        let services: Vec<ServiceName> = c
            .services
            .iter()
            .filter_map(|s| service_key(s.as_str()))
            .collect();
        // A rule naming services none of which parses applies to none.
        if services.is_empty() && !c.services.is_empty() {
            continue;
        }
        push(&mut out, services, &c.fields);
    }
    for m in containers {
        let in_keys = keys
            .iter()
            .any(|k| k.node == m.node && k.project == m.project);
        if !in_keys {
            continue;
        }
        let container = OpTarget::Container {
            node: m.node.clone(),
            project: m.project.clone(),
            container: m.container.clone(),
            root: m.root.clone(),
        };
        for rule in live().filter(|r| matches!(r.target, Target::Container { .. })) {
            if !rule.target.covers(&container) {
                continue;
            }
            out.exec_privileged |= rule.exec_privileged && rule.lists_exec();
            if let (Some(c), Some(s)) = (&rule.compose, service_key(&m.service)) {
                push(&mut out, vec![s], &c.fields);
            }
        }
    }
    let nodes: BTreeSet<&str> = keys.iter().map(|k| k.node.as_str()).collect();
    for node in nodes {
        push(&mut out, Vec::new(), &policy.shared_for(node));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn spec(v: Value) -> GrantSpec {
        serde_json::from_value(v).unwrap()
    }

    fn key(project: &str, root: Option<&str>) -> BTreeSet<ProjectKey> {
        BTreeSet::from([ProjectKey {
            node: "box4".into(),
            project: project.into(),
            root: root.map(str::to_string),
        }])
    }

    fn container(project: &str, service: &str, name: &str) -> ServiceMatch {
        ServiceMatch {
            project: project.into(),
            service: service.into(),
            node: "box4".into(),
            container: name.into(),
            state: "running".into(),
            status: String::new(),
            image: String::new(),
            compose_path: String::new(),
            ports: vec![],
            root: Some("docker".into()),
        }
    }

    fn resolve(spec: &GrantSpec, keys: &BTreeSet<ProjectKey>) -> Value {
        let a = resolve_allowance(spec, keys, &[], &PolicyConfig::defaults(), Timestamp::now());
        serde_json::to_value(a).unwrap()
    }

    fn project(name: &str) -> Value {
        json!({"type": "project", "node": "box4", "project": name})
    }

    /// Every rule covering the project gives an entry of its fields,
    /// whatever its ops, never merged with another's; a rule on another
    /// project gives nothing (no leak between projects).
    #[test]
    fn covering_rules_each_give_an_entry_and_other_projects_do_not_leak() {
        let s = spec(json!({"allow": [
            {"ops": ["compose.up"], "target": project("app"),
             "compose": {"networks": ["net-a"]}},
            {"ops": ["file.read"], "target": project("app"),
             "compose": {"networks": ["net-b"], "gpu": true}},
            {"ops": ["compose.up"], "target": {"type": "root", "node": "box4", "root": "docker"},
             "compose": {"log_drivers": ["local"]}},
            {"ops": ["service.status"], "target": {"type": "node", "node": "box4"},
             "compose": {"oom": true}},
            {"ops": ["compose.up"], "target": project("other"),
             "compose": {"privileged": true, "networks": ["net-other"]}},
            {"ops": ["compose.up"], "target": {"type": "node", "node": "box9"},
             "compose": {"annotations": true}},
        ]}));
        assert_eq!(
            resolve(&s, &key("app", Some("docker"))),
            json!({"entries": [
                {"fields": {"networks": ["net-a"]}},
                {"fields": {"networks": ["net-b"], "gpu": true}},
                {"fields": {"log_drivers": ["local"]}},
                {"fields": {"oom": true}},
            ]})
        );
        // The root rule covers only a project whose root is known to be it.
        assert_eq!(
            resolve(&s, &key("app", None)),
            json!({"entries": [
                {"fields": {"networks": ["net-a"]}},
                {"fields": {"networks": ["net-b"], "gpu": true}},
                {"fields": {"oom": true}},
            ]})
        );
        assert_eq!(
            resolve(&s, &key("other", None)),
            json!({"entries": [
                {"fields": {"oom": true}},
                {"fields": {"privileged": true, "networks": ["net-other"]}},
            ]})
        );
        assert_eq!(resolve(&s, &BTreeSet::new()), json!({}));
    }

    #[test]
    fn services_narrow_the_fields() {
        let s = spec(json!({"allow": [
            {"ops": ["compose.up"], "target": project("app"),
             "compose": {"services": ["web", "worker"], "networks": ["net-a"]}},
            {"ops": ["compose.up"], "target": project("app"),
             "compose": {"services": ["web"], "cap_add": ["NET_ADMIN"]}},
        ]}));
        assert_eq!(
            resolve(&s, &key("app", None)),
            json!({"entries": [
                {"services": ["web", "worker"], "fields": {"networks": ["net-a"]}},
                {"services": ["web"], "fields": {"cap_add": ["NET_ADMIN"]}},
            ]})
        );
    }

    /// A container rule's allowance goes to its container's compose
    /// service, and only for a call that resolved that container.
    #[test]
    fn a_container_rule_maps_to_its_service() {
        let s = spec(json!({"allow": [
            {"ops": ["docker.exec"],
             "target": {"type": "container", "node": "box4", "container": "app-web-1"},
             "compose": {"devices": ["/dev/dri/renderD128"]}, "exec_privileged": true},
        ]}));
        let web = container("app", "web", "app-web-1");
        let other = container("app", "db", "app-db-1");
        let a = resolve_allowance(
            &s,
            &key("app", Some("docker")),
            &[&web, &other],
            &PolicyConfig::defaults(),
            Timestamp::now(),
        );
        assert_eq!(
            serde_json::to_value(a).unwrap(),
            json!({"entries": [{"services": ["web"],
                                "fields": {"devices": ["/dev/dri/renderD128"]}}],
                   "exec_privileged": true})
        );
        let a = resolve_allowance(
            &s,
            &key("app", Some("docker")),
            &[&other],
            &PolicyConfig::defaults(),
            Timestamp::now(),
        );
        assert!(a.is_empty(), "{a:?}");
    }

    /// The node's `shared` set is an entry of its own, for every service.
    #[test]
    fn shared_is_an_entry_for_every_service() {
        let policy = PolicyConfig::from_yaml(
            "shared:\n  all: {log_drivers: [local]}\n  nodes:\n    box4: {networks: [net-traefik]}\n    box9: {networks: [net-x]}\n",
        )
        .unwrap();
        let s = spec(json!({"allow": [
            {"ops": ["compose.up"], "target": project("app"),
             "compose": {"networks": ["net-a"]}},
        ]}));
        let a = resolve_allowance(&s, &key("app", None), &[], &policy, Timestamp::now());
        assert_eq!(
            serde_json::to_value(a).unwrap(),
            json!({"entries": [
                {"fields": {"networks": ["net-a"]}},
                {"fields": {"networks": ["net-traefik"], "log_drivers": ["local"]}},
            ]})
        );
        // A grant with no allowance of its own still gets the shared set
        // for a project call, and nothing for a call in no project.
        let plain = spec(json!({"allow": [{"ops": ["compose.up"], "target": project("app")}]}));
        let a = resolve_allowance(&plain, &key("app", None), &[], &policy, Timestamp::now());
        assert_eq!(
            serde_json::to_value(a).unwrap(),
            json!({"entries": [{"fields": {"networks": ["net-traefik"], "log_drivers": ["local"]}}]})
        );
        assert!(
            resolve_allowance(&plain, &BTreeSet::new(), &[], &policy, Timestamp::now()).is_empty()
        );
    }

    /// `exec_privileged` comes only from a covering rule listing an exec
    /// op; it cannot be written on any other rule.
    #[test]
    fn exec_privileged_only_from_exec_rules() {
        let s = spec(json!({"allow": [
            {"ops": ["compose.oneshot"], "target": project("app"), "exec_privileged": true},
            {"ops": ["docker.exec"], "target": project("other"), "exec_privileged": true},
        ]}));
        assert_eq!(
            resolve(&s, &key("app", None)),
            json!({"exec_privileged": true})
        );
        let no = spec(json!({"allow": [
            {"ops": ["docker.exec"], "target": project("app")},
        ]}));
        assert_eq!(resolve(&no, &key("app", None)), json!({}));
        let e = serde_json::from_value::<GrantSpec>(json!({"allow": [
            {"ops": ["compose.up"], "target": project("app"), "exec_privileged": true}]}))
        .unwrap_err();
        assert!(e.to_string().contains("exec_privileged"), "{e}");
    }

    /// Two rules on `all` never widen each other, through the helper's own
    /// decider: one rule's `secret_mounts` (with its own `binds`) lifts the
    /// secret checks for its bind only; the other rule's bind and capability
    /// are judged on their own.
    #[test]
    fn two_rules_on_all_never_widen_each_other() {
        use hlctrl_priv::baseline::Baseline;
        use hlctrl_priv::baseline::item::Item;
        use hlctrl_priv::compose::decide::decide;
        use hlctrl_priv::compose::extract::HostPath;
        use hlctrl_priv::compose::hostfs::RealHostFs;
        use hlctrl_priv::compose::judge::{Class, Findings, Judged, Origin};
        use hlctrl_priv::ops::caller::Caller;
        use hlctrl_priv::path::NormPath;
        use hlctrl_priv::proto::docker_ops::{FixedBindRule as Fixed, HostPathKind};
        use hlctrl_priv::proto::role::{ProjectSet, Role, TenantRole};
        use hlctrl_priv::proto::types::ProjectName;

        let s = spec(json!({"allow": [
            {"ops": ["compose.up"], "target": project("app"),
             "compose": {"binds": [{"source": "/srv/pool", "mode": "ro"}],
                         "secret_mounts": true}},
            {"ops": ["compose.up"], "target": project("app"),
             "compose": {"binds": [{"source": "/srv/other", "mode": "ro"}],
                         "cap_add": ["NET_ADMIN"]}},
        ]}));
        let a = resolve_allowance(
            &s,
            &key("app", None),
            &[],
            &PolicyConfig::defaults(),
            Timestamp::now(),
        );
        assert_eq!(a.entries.len(), 2, "{a:?}");
        let caller = Caller::of(&Role::Tenant(Box::new(TenantRole::new(
            ProjectSet::one(ProjectName::parse("app").unwrap()),
            a,
        ))));
        // A read-only mount of `path` holding other projects' secrets: its
        // trail stops at `floor:secret_dir`, its wide trail does not.
        let mount = |path: &str| {
            let bind = || Item::Bind {
                source: path.into(),
                rw: false,
            };
            let p = NormPath::parse(path).unwrap();
            Judged::with_trail(
                Some("web".into()),
                HostPathKind::VolumeBind,
                path.into(),
                true,
                vec![Class::out_of_scope(bind(), Fixed::SecretDir)],
                Some(vec![Class::out_of_scope(bind(), Fixed::NotAllowed)]),
                Origin::Bind {
                    hp: HostPath {
                        service: Some("web".into()),
                        kind: HostPathKind::VolumeBind,
                        path: path.into(),
                        base: None,
                        read_only: true,
                        raw: false,
                        optional: false,
                        interp: None,
                    },
                    resolved: Some((p.clone(), p)),
                    own_tree: false,
                },
            )
        };
        let cap = Judged::with_trail(
            Some("web".into()),
            HostPathKind::Capability,
            "cap_add:NET_ADMIN".into(),
            false,
            vec![Class::out_of_scope(
                Item::Cap {
                    name: "NET_ADMIN".into(),
                },
                Fixed::CapAdd,
            )],
            None,
            Origin::Content,
        );
        let verdicts = || -> Vec<String> {
            let f = Findings::new(vec![mount("/srv/pool"), mount("/srv/other"), cap.clone()]);
            decide(&f, &caller, &Baseline::empty(), &RealHostFs)
                .reports
                .into_iter()
                .map(|r| {
                    if r.allowed {
                        format!("ok:{}", r.rule)
                    } else {
                        r.rule
                    }
                })
                .collect()
        };
        // The first rule's `secret_mounts` widens its own bind, not the
        // second rule's; the second rule's capability holds.
        assert_eq!(
            verdicts(),
            [
                "ok:allowance:binds",
                "floor:secret_dir",
                "ok:allowance:cap_add"
            ]
        );
    }

    /// Two rules for the same services are two entries, each applying to
    /// them whatever image they run.
    #[test]
    fn two_rules_are_two_entries() {
        let s = spec(json!({"allow": [
            {"ops": ["compose.up"], "target": project("app"),
             "compose": {"cap_add": ["NET_ADMIN"]}},
            {"ops": ["compose.up"], "target": project("app"),
             "compose": {"privileged": true}},
        ]}));
        assert_eq!(
            resolve(&s, &key("app", None)),
            json!({"entries": [
                {"fields": {"cap_add": ["NET_ADMIN"]}},
                {"fields": {"privileged": true}},
            ]})
        );
    }

    #[test]
    fn project_keys_name_a_new_project_under_a_root() {
        let t = [
            OpTarget::Path {
                node: "box4".into(),
                project: None,
                path: "/tank/docker/newapp/compose.yaml".into(),
                root: Some("docker".into()),
                rel_in_root: Some("newapp/compose.yaml".into()),
            },
            OpTarget::Dataset {
                node: "box4".into(),
                dataset: "tank/x".into(),
            },
        ];
        assert_eq!(
            project_keys(&t).into_iter().collect::<Vec<_>>(),
            [ProjectKey {
                node: "box4".into(),
                project: "newapp".into(),
                root: Some("docker".into()),
            }]
        );
    }

    fn trusted_policy() -> PolicyConfig {
        PolicyConfig::from_yaml(
            "trusted_projects:\n  - {node: box4, project: app, reason: dev, until: 2026-12-01T00:00:00Z}\n  - {node: box4, project: lab, reason: lab}\n",
        )
        .unwrap()
    }

    fn ts(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    /// `trusted` is set for a listed, unexpired node and project only: not
    /// for another project, the same project on another node, an expired
    /// entry, a call in no project, or a call spanning an untrusted
    /// project. No grant field sets it.
    #[test]
    fn trusted_is_set_only_for_a_listed_unexpired_project() {
        let policy = trusted_policy();
        let plain = spec(json!({"allow": [{"ops": ["compose.up"], "target": project("app")}]}));
        let before = ts("2026-11-30T00:00:00Z");
        let after = ts("2026-12-01T00:00:01Z");
        let on = |keys: &BTreeSet<ProjectKey>, now| {
            resolve_allowance(&plain, keys, &[], &policy, now).trusted
        };
        assert!(on(&key("app", None), before));
        assert!(!on(&key("app", None), after), "expired");
        assert!(on(&key("lab", None), after), "no end");
        assert!(!on(&key("other", None), before));
        let elsewhere = BTreeSet::from([ProjectKey {
            node: "box9".into(),
            project: "app".into(),
            root: None,
        }]);
        assert!(!on(&elsewhere, before));
        assert!(!on(&BTreeSet::new(), before));
        let mut both = key("app", None);
        both.extend(key("other", None));
        assert!(!on(&both, before), "one untrusted project");
        let mut two = key("app", None);
        two.extend(key("lab", None));
        assert!(on(&two, before));
        assert_eq!(
            trusted_for(&two, &policy, before),
            Some(Some(ts("2026-12-01T00:00:00Z")))
        );
        assert_eq!(trusted_for(&key("lab", None), &policy, before), Some(None));
        // No grant field names it.
        assert!(
            serde_json::from_value::<GrantSpec>(json!({"allow": [
                {"ops": ["compose.up"], "target": project("app"), "trusted": true}]}))
            .is_err()
        );
        assert!(
            serde_json::from_value::<GrantSpec>(json!({"allow": [
                {"ops": ["compose.up"], "target": project("app"),
                 "compose": {"trusted": true}}]}))
            .is_err()
        );
    }

    /// A grant whose only allowance is the trusted flag keeps it: the role
    /// is not collapsed to an empty allowance. An operator stays admin.
    #[test]
    fn caller_for_keeps_the_trusted_flag_alone() {
        let policy = PolicyConfig::from_yaml(
            "trusted_projects:\n  - {node: box4, project: app, reason: dev, until: 2999-01-01T00:00:00Z}\n",
        )
        .unwrap();
        let now = Timestamp::now();
        let grant = Principal::Grant(std::sync::Arc::new(crate::grants::Grant {
            id: crate::grants::GrantId::parse("grt_00000000000000aa").unwrap(),
            label: crate::grants::GrantLabel::parse("dev").unwrap(),
            spec: spec(json!({"allow": [
                {"ops": ["compose.up"], "target": project("app")}]})),
            spec_hash: String::new(),
            created_at: now,
            created_by: "oauth:op".into(),
            expires_at: None,
            revoked: None,
        }));
        let targets = [OpTarget::Project {
            node: "box4".into(),
            project: "app".into(),
            root: None,
        }];
        let CallerRole::Tenant(t) = caller_for(&grant, &targets, &[], &policy) else {
            panic!("a grant is a tenant")
        };
        assert!(t.allowance().trusted);
        assert!(t.allowance().entries.is_empty());
        assert_eq!(t.trusted_end(), Some("2999-01-01T00:00:00Z"));
        let other = [OpTarget::Project {
            node: "box4".into(),
            project: "other".into(),
            root: None,
        }];
        assert_eq!(
            caller_for(&grant, &other, &[], &policy),
            CallerRole::Tenant(TenantAllowance::none())
        );
        let op = Principal::Operator {
            credential: crate::principal::OperatorCredential::StaticToken,
            sub: None,
            client_id: None,
        };
        assert_eq!(caller_for(&op, &targets, &[], &policy), CallerRole::Admin);
    }

    #[test]
    fn an_operator_is_admin() {
        let op = Principal::Operator {
            credential: crate::principal::OperatorCredential::StaticToken,
            sub: None,
            client_id: None,
        };
        assert_eq!(
            caller_for(&op, &[], &[], &PolicyConfig::defaults()),
            CallerRole::Admin
        );
    }

    /// Only this module puts an allowance into a role, and only through
    /// the witness: no other source file of the crate names the
    /// constructors.
    #[test]
    fn only_role_rs_builds_a_tenant_allowance() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![dir];
        let mut offenders = Vec::new();
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                    continue;
                }
                if p.extension().is_none_or(|x| x != "rs") || p.ends_with("role.rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&p).unwrap();
                for needle in [
                    concat!("TenantAllowance::", "new("),
                    concat!("Role::", "Tenant("),
                ] {
                    // A whole path only: `CallerRole::Tenant(` is not the
                    // wire role.
                    let named = text.match_indices(needle).any(|(i, _)| {
                        !text[..i]
                            .chars()
                            .next_back()
                            .is_some_and(|c| c.is_alphanumeric() || c == '_')
                    });
                    if named {
                        offenders.push(format!("{}: {needle}", p.display()));
                    }
                }
            }
        }
        assert!(offenders.is_empty(), "{offenders:?}");
    }
}
