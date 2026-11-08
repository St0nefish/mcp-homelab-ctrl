//! The caller role an authorized action runs for, built from the
//! authorization decision and nothing else.
//!
//! [`caller_for`] is called by `HomelabServer::authorize` alone, with the
//! subject the witness ([`crate::authz::Authorized`]) is made for, so a
//! helper request carries the role of the call that was authorized:
//!
//! - an operator is the owner: [`CallerRole::Admin`];
//! - a grant is a tenant whose allowance is resolved here
//!   ([`resolve_allowance`]): the `compose` allowance of every rule that
//!   covers the subject's project, whatever ops the rule lists (the
//!   allowance is about the project's content), narrowed by the rule's
//!   `services` (a container rule: its container's compose service), with
//!   `server.yaml` `shared` for the node added to every service. Its
//!   `exec_privileged` is set when a covering rule listing `docker.exec` or
//!   `compose.oneshot` sets it.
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
use hlctrl_priv::proto::role::{Allowance, AllowanceFields};
use hlctrl_priv::proto::types::ServiceName;

use crate::grants::{self, GrantSpec, Target};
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
            let allowance = resolve_allowance(&g.spec, &keys, containers, policy);
            if allowance.is_empty() {
                CallerRole::Tenant(TenantAllowance::none())
            } else {
                CallerRole::Tenant(TenantAllowance::new(allowance))
            }
        }
    }
}

/// `fields` into `into`. Two images for one entry (a spec stored before
/// [`grants::InvalidGrant::AllowanceImageConflict`] was checked) fail
/// closed: the union would hold no pin, which would let the allowance's
/// items through for any image, so `into` is kept as it was and `fields`
/// adds nothing (logged).
fn add(into: &mut AllowanceFields, fields: &AllowanceFields) {
    let before = into.clone();
    if grants::union_fields(into, fields).is_err() {
        *into = before;
        tracing::warn!(
            "grant allowance: two rules covering one service name different images; \
             the later rule's allowance adds nothing"
        );
    }
}

/// The helper's service name for a grant's, or for a container's compose
/// service. Validated when the spec was written; a name that still does
/// not parse adds nothing.
fn service_key(name: &str) -> Option<ServiceName> {
    ServiceName::parse(name).ok()
}

/// The allowance of a tenant holding `spec`, for a call concerning the
/// projects `keys` and the containers `containers`:
///
/// - every rule (other than a container rule) whose target covers one of
///   the projects (a node rule on its node, a root rule on its root, the
///   project's rule; [`Target::covers`]) adds its `compose` fields to `all`,
///   or with `services` to each of those services;
/// - a container rule covering one of `containers` adds its fields to that
///   container's compose service;
/// - `shared` for each node of `keys` is added to `all`;
/// - `exec_privileged` is set when one of those rules lists an exec op and
///   sets it.
///
/// A rule only counts when at least one of its ops takes effect (a stored
/// node rule whose every op refuses one counts for nothing). No project:
/// nothing.
pub(crate) fn resolve_allowance(
    spec: &GrantSpec,
    keys: &BTreeSet<ProjectKey>,
    containers: &[&ServiceMatch],
    policy: &PolicyConfig,
) -> Allowance {
    let mut out = Allowance::default();
    if keys.is_empty() {
        return out;
    }
    let live = || spec.rules().iter().filter(|r| r.takes_effect_somewhere());
    for key in keys {
        let project = OpTarget::Project {
            node: key.node.clone(),
            project: key.project.clone(),
            root: key.root.clone(),
        };
        for rule in live().filter(|r| !matches!(r.target, Target::Container { .. })) {
            if !rule.target.covers(&project) {
                continue;
            }
            out.exec_privileged |= rule.exec_privileged && rule.lists_exec();
            let Some(c) = &rule.compose else { continue };
            if c.services.is_empty() {
                add(&mut out.all, &c.fields);
            } else {
                for s in c.services.iter().filter_map(|s| service_key(s.as_str())) {
                    add(out.services.entry(s).or_default(), &c.fields);
                }
            }
        }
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
                add(out.services.entry(s).or_default(), &c.fields);
            }
        }
    }
    let nodes: BTreeSet<&str> = keys.iter().map(|k| k.node.as_str()).collect();
    for node in nodes {
        add(&mut out.all, &policy.shared_for(node));
    }
    out.services.retain(|_, f| !f.is_empty());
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
        let a = resolve_allowance(spec, keys, &[], &PolicyConfig::defaults());
        serde_json::to_value(a).unwrap()
    }

    fn project(name: &str) -> Value {
        json!({"type": "project", "node": "box4", "project": name})
    }

    /// Every rule covering the project adds its fields, whatever its ops;
    /// a rule on another project adds nothing (no leak between projects).
    #[test]
    fn covering_rules_union_and_other_projects_do_not_leak() {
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
            json!({"all": {"networks": ["net-a", "net-b"], "gpu": true,
                           "log_drivers": ["local"], "oom": true}})
        );
        // The root rule covers only a project whose root is known to be it.
        assert_eq!(
            resolve(&s, &key("app", None)),
            json!({"all": {"networks": ["net-a", "net-b"], "gpu": true, "oom": true}})
        );
        assert_eq!(
            resolve(&s, &key("other", None)),
            json!({"all": {"privileged": true, "networks": ["net-other"], "oom": true}})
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
            json!({"services": {
                "web": {"networks": ["net-a"], "cap_add": ["NET_ADMIN"]},
                "worker": {"networks": ["net-a"]}}})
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
        );
        assert_eq!(
            serde_json::to_value(a).unwrap(),
            json!({"services": {"web": {"devices": ["/dev/dri/renderD128"]}},
                   "exec_privileged": true})
        );
        let a = resolve_allowance(
            &s,
            &key("app", Some("docker")),
            &[&other],
            &PolicyConfig::defaults(),
        );
        assert!(a.is_empty(), "{a:?}");
    }

    #[test]
    fn shared_is_merged_into_all() {
        let policy = PolicyConfig::from_yaml(
            "shared:\n  all: {log_drivers: [local]}\n  nodes:\n    box4: {networks: [net-traefik]}\n    box9: {networks: [net-x]}\n",
        )
        .unwrap();
        let s = spec(json!({"allow": [
            {"ops": ["compose.up"], "target": project("app"),
             "compose": {"networks": ["net-a"]}},
        ]}));
        let a = resolve_allowance(&s, &key("app", None), &[], &policy);
        assert_eq!(
            serde_json::to_value(a).unwrap(),
            json!({"all": {"networks": ["net-a", "net-traefik"], "log_drivers": ["local"]}})
        );
        // A grant with no allowance of its own still gets the shared set
        // for a project call, and nothing for a call in no project.
        let plain = spec(json!({"allow": [{"ops": ["compose.up"], "target": project("app")}]}));
        let a = resolve_allowance(&plain, &key("app", None), &[], &policy);
        assert_eq!(
            serde_json::to_value(a).unwrap(),
            json!({"all": {"networks": ["net-traefik"], "log_drivers": ["local"]}})
        );
        assert!(resolve_allowance(&plain, &BTreeSet::new(), &[], &policy).is_empty());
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

    /// Two images for one entry (a spec stored before the check) fail
    /// closed: the earlier pin and its items stay, the later rule adds
    /// nothing, so no item is admitted for an unpinned image.
    #[test]
    fn a_second_image_adds_nothing() {
        let fields = |v: Value| -> AllowanceFields { serde_json::from_value(v).unwrap() };
        let mut into = fields(json!({"image": "nginx", "cap_add": ["NET_ADMIN"]}));
        add(
            &mut into,
            &fields(json!({"image": "httpd", "privileged": true})),
        );
        assert_eq!(
            serde_json::to_value(&into).unwrap(),
            json!({"image": "nginx", "cap_add": ["NET_ADMIN"]})
        );
        add(&mut into, &fields(json!({"image": "nginx", "oom": true})));
        assert_eq!(
            serde_json::to_value(&into).unwrap(),
            json!({"image": "nginx", "cap_add": ["NET_ADMIN"], "oom": true})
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
