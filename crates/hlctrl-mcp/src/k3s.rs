//! The k3s tools (`homelab_k3s_*`): who a call is for, its authorization and
//! its approval. The operations themselves are
//! [`hlctrl_core::kube::write`], which the CLI calls too.
//!
//! An operator is the admin everywhere. A grant is a tenant of the
//! namespaces its `namespace` rules name for the op, and so is an OAuth
//! client that `principals` restricts: [`scope`] is the one place that is
//! read from the rules. The helper refuses anything outside it, and every
//! call is authorized here besides, on the namespaces it resolved to.

use std::collections::{BTreeMap, BTreeSet};

use hlctrl_core::error::HlError;
use hlctrl_core::inventory::Inventory;
use hlctrl_core::kube::Scope;
use hlctrl_core::kube::write::{
    Cluster, KubeApp, KubeJob, KubePlan, ObjectRef, Outcome, Recorder, Workload,
};
use hlctrl_core::kube::{KubeContainer, scaffold, write};
use hlctrl_core::op_target::OpTarget;
use hlctrl_core::standards::manifests;
use hlctrl_priv::proto::kube_ops::Namespace;
use hlctrl_priv::proto::kube_write::{ChangeAction, KubeTenant};
use hlctrl_priv::proto::role::CallerKind;
use serde_json::{Map, Value, json};

use crate::approval::{ApprovalRequest, Reason, ToolMode, config::Ask, triggers};
use crate::authz::{Authorized, Pod, Subject, permits};
use crate::grants::{GrantSpec, Target};
use crate::principal::{self, Principal};
use crate::{HomelabServer, PolicyKey};

pub(crate) mod secrets;

/// The k3s scope of `op` for `principal`.
pub(crate) fn scope(principal: &Principal, op: &str) -> Scope {
    match principal {
        Principal::Operator { .. } => {
            match principal::client_limit().filter(|_| principal.is_oauth_operator()) {
                Some(principal::ClientLimit::Rules(rules)) => of_rules(&rules, op, None),
                Some(principal::ClientLimit::Nothing) => Scope::Tenant(BTreeMap::new()),
                None => Scope::Admin,
            }
        }
        Principal::Grant(g) => of_rules(&g.spec, op, None),
    }
}

/// [`scope`], for an op that runs a command in `namespace` of `node`: that
/// namespace alone, with what the rules covering it say of a pod that reaches
/// out of it.
fn scope_at(principal: &Principal, op: &str, node: &str, namespace: &str) -> Scope {
    let at = Some((node, namespace));
    match principal {
        Principal::Operator { .. } => {
            match principal::client_limit().filter(|_| principal.is_oauth_operator()) {
                Some(principal::ClientLimit::Rules(rules)) => of_rules(&rules, op, at),
                Some(principal::ClientLimit::Nothing) => Scope::Tenant(BTreeMap::new()),
                None => Scope::Admin,
            }
        }
        Principal::Grant(g) => of_rules(&g.spec, op, at),
    }
}

fn of_rules(spec: &GrantSpec, op: &str, at: Option<(&str, &str)>) -> Scope {
    let mut nodes: BTreeMap<String, KubeTenant> = BTreeMap::new();
    for rule in spec.rules_listing(op) {
        let Target::Namespace { node, namespace } = &rule.target else {
            continue;
        };
        if at.is_some_and(|(n, ns)| n != node.as_str() || ns != namespace.as_str()) {
            continue;
        }
        let target = object(node.as_str(), namespace.as_str(), String::new());
        // A deny rule takes it away again.
        if !spec.allows(op, &target) {
            continue;
        }
        let t = nodes
            .entry(node.as_str().to_string())
            .or_insert_with(|| KubeTenant {
                namespaces: BTreeSet::<Namespace>::new(),
                exec_privileged: false,
            });
        t.namespaces.insert(namespace.clone());
        // Of one namespace only: a rule for another says nothing of this one.
        t.exec_privileged |= at.is_some() && rule.exec_privileged;
    }
    Scope::Tenant(nodes)
}

fn object(node: &str, namespace: &str, object: String) -> OpTarget {
    OpTarget::Namespace {
        node: node.to_string(),
        namespace: namespace.to_string(),
        object,
    }
}

/// What a k3s change is authorized on: an object, or an application's objects
/// in each of its namespaces.
#[derive(Debug, Clone)]
pub(crate) struct InNamespaces {
    node: String,
    namespaces: Vec<String>,
    what: String,
}

impl Subject for InNamespaces {
    fn targets(&self) -> Vec<OpTarget> {
        // Nothing in any namespace is not in a grant's either.
        if self.namespaces.is_empty() {
            return vec![object(&self.node, "", self.what.clone())];
        }
        self.namespaces
            .iter()
            .map(|ns| object(&self.node, ns, self.what.clone()))
            .collect()
    }
}

/// A call as its handler took it apart.
#[derive(Debug, Default)]
pub(crate) struct Call<'a> {
    pub node: Option<&'a str>,
    pub reason: Option<&'a str>,
    pub changelog: Option<bool>,
}

/// The changes of a plan as a diff: what an approval prompt shows.
fn plan_text(plan: &KubePlan) -> String {
    let mut out = String::new();
    for c in &plan.changes {
        let action = match c.action {
            ChangeAction::Create => "create",
            ChangeAction::Update => "update",
        };
        out.push_str(&format!("@@ {action} {} @@\n", c.object));
        for f in &c.fields {
            for (sign, v) in [('-', &f.before), ('+', &f.after)] {
                if let Some(v) = v {
                    out.push_str(&format!("{sign}{}: {v}\n", f.path));
                }
            }
        }
        if c.more > 0 {
            out.push_str(&format!(" … {} more field(s)\n", c.more));
        }
    }
    out
}

fn names(objects: &[ObjectRef]) -> Vec<String> {
    objects.iter().map(ToString::to_string).collect()
}

impl HomelabServer {
    fn cluster<'a>(&'a self, inv: &'a Inventory, scope: &'a Scope) -> Cluster<'a> {
        Cluster {
            runner: self.runner.as_ref(),
            inv,
            cfg: &self.cfg,
            scope,
        }
    }

    /// The inventory and the scope of `op`. Refused, as anything outside a
    /// grant's rules is, when the caller has none, or none on `node`: whether
    /// that node exists or runs k3s is not for it to learn.
    async fn k3s_scope(
        &self,
        principal: &Principal,
        op: &'static str,
        named: Value,
        node: Option<&str>,
    ) -> Result<(Inventory, Scope), HlError> {
        let scope = scope(principal, op);
        let refused = |why: &'static str| Err(self.refuse(op, named.clone(), why));
        if scope.is_empty() {
            return refused("no rule covers a k3s namespace for this op");
        }
        let inv = self.load_inventory().await?;
        if scope != Scope::Admin && !self.cluster(&inv, &scope).has_node(node) {
            return refused("no rule covers a namespace of a k3s node by that name");
        }
        Ok((inv, scope))
    }

    fn k3s_recorder<'a>(
        &'a self,
        op: &'static str,
        git: &'a hlctrl_core::git::GitRepo,
        call: &Call<'a>,
    ) -> Recorder<'a> {
        Recorder {
            cfg: &self.cfg,
            git,
            guard: &self.state_guard,
            reason: call.reason,
            mode: self.entry_mode(PolicyKey { op, project: None }, call.changelog),
        }
    }

    /// Ask about a call, with the reasons its tool's triggers give. Every
    /// change passes here before it acts.
    async fn approve_k3s(
        &self,
        principal: &Principal,
        tool: &str,
        op: &str,
        target: Value,
        reasons: Vec<Reason>,
    ) -> Result<(), HlError> {
        let target = match target {
            Value::Object(m) => m,
            _ => Map::new(),
        };
        self.require_approval(
            principal,
            ApprovalRequest {
                tool: tool.to_string(),
                op: op.to_string(),
                target_label: "Target",
                target,
                reasons,
            },
        )
        .await?;
        // Inside a gathering scope, and for a proposal's capture.
        self.settle_approval(principal).await
    }

    fn privileged_reason(&self, privileged: bool, container: String) -> Vec<Reason> {
        let ask = self.policy.current().approval().triggers.exec_privileged == Ask::Ask;
        if privileged && ask {
            vec![Reason::ExecPrivileged { container }]
        } else {
            Vec::new()
        }
    }

    /// `homelab_k3s_diff`, and the plan an apply is decided on.
    pub(crate) async fn k3s_plan(
        &self,
        principal: &Principal,
        op: &'static str,
        cluster: Cluster<'_>,
        node: &str,
        app: &KubeApp,
        prune: bool,
    ) -> Result<(KubePlan, Authorized<InNamespaces>), HlError> {
        let plan = cluster.diff(node, app, prune).await?;
        let auth = self.authorize(principal, op, self.of_app(node, app, &plan.namespaces))?;
        Ok((plan, auth))
    }

    fn of_app(&self, node: &str, app: &KubeApp, namespaces: &[String]) -> InNamespaces {
        InNamespaces {
            node: node.to_string(),
            namespaces: namespaces.to_vec(),
            what: format!("application {}", app.as_str()),
        }
    }

    pub(crate) async fn k3s_diff(
        &self,
        principal: &Principal,
        app: &str,
        prune: bool,
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        const OP: &str = "kube.diff";
        let name = write::app(app)?;
        let named = json!({"type": "k3s_application", "app": app, "node": call.node});
        let (inv, scope) = self.k3s_scope(principal, OP, named, call.node).await?;
        self.enforce_policy(OP, None, None)?;
        let cluster = self.cluster(&inv, &scope);
        let node = cluster.node(call.node)?;
        let (plan, _auth) = self
            .k3s_plan(principal, OP, cluster, &node, &name, prune)
            .await?;
        let policy = self.policy.current();
        let standards =
            manifests::report(policy.standards(), &node, &name, plan.standards.as_ref());
        Ok(write::plan_body(&node, &name, &plan, standards.as_ref()))
    }

    pub(crate) async fn k3s_apply(
        &self,
        principal: &Principal,
        app: &str,
        prune: bool,
        wait_seconds: Option<u32>,
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        const OP: &str = "kube.apply";
        let name = write::app(app)?;
        let wait = write::wait(wait_seconds)?;
        let named = json!({"type": "k3s_application", "app": app, "node": call.node});
        let (inv, scope) = self.k3s_scope(principal, OP, named, call.node).await?;
        self.enforce_policy(OP, None, call.reason)?;
        let cluster = self.cluster(&inv, &scope);
        let node = cluster.node(call.node)?;
        let (plan, _auth) = self
            .k3s_plan(principal, OP, cluster, &node, &name, prune)
            .await?;
        let standards = {
            let kind = match &scope {
                Scope::Admin => CallerKind::Admin,
                Scope::Tenant(_) => CallerKind::Tenant,
            };
            let policy = self.policy.current();
            let sources = plan.standards.as_ref();
            manifests::judge(policy.standards(), kind, &node, &name, sources)?
        };
        let mut reasons = Vec::new();
        let items = triggers::evaluate(
            &plan.items,
            &self.policy.current().approval().triggers,
            None,
        );
        if !items.is_empty() {
            reasons.push(Reason::NewItems { items, omitted: 0 });
        }
        let mut gone = names(&plan.claims);
        if prune {
            gone.extend(names(&plan.orphans));
        }
        if !gone.is_empty() {
            reasons.push(Reason::K3sDelete {
                node: node.clone(),
                objects: gone,
            });
        }
        let called = write::compose_names(&name, &plan);
        let (beside, compose_note) = self
            .beside_compose(principal, cluster, &node, &called)
            .await?;
        reasons.extend(beside);
        let target = json!({
            "node": node, "app": name, "namespaces": plan.namespaces, "prune": prune,
            "plan": plan.digest, "diff": plan_text(&plan),
        });
        self.approve_k3s(principal, "homelab_k3s_apply", OP, target, reasons)
            .await?;
        let git = self.state_git();
        let subject = format!("application {} applied", name.as_str());
        let change = write::Change {
            op: "apply",
            node: &node,
            subject: &subject,
        };
        let (done, changelog) = self
            .k3s_recorder(OP, &git, &call)
            .run(
                change,
                cluster.apply(&node, &name, prune, plan.digest.clone()),
            )
            .await?;
        let mut body = write::plan_body(&node, &name, &done.plan, standards.as_ref());
        body["pruned"] = json!(done.pruned);
        if let Some(n) = compose_note {
            body["compose_note"] = json!(n);
        }
        body["changelog"] = changelog;
        self.k3s_after(principal, &inv, &node, &done.plan.workloads, wait)
            .await
            .attach(&mut body);
        Ok(body)
    }

    /// How the workloads of a change came out. What is looked at is what the
    /// change was authorized on, so it needs no op of its own.
    async fn k3s_after(
        &self,
        principal: &Principal,
        inv: &Inventory,
        node: &str,
        workloads: &[ObjectRef],
        wait: std::time::Duration,
    ) -> Outcome {
        let namespaces: BTreeSet<Namespace> = workloads
            .iter()
            .filter_map(|o| Namespace::parse(&o.namespace).ok())
            .collect();
        let scope = match principal {
            Principal::Operator { .. } if principal::client_limit().is_none() => Scope::Admin,
            _ => Scope::Tenant(BTreeMap::from([(
                node.to_string(),
                KubeTenant {
                    namespaces,
                    exec_privileged: false,
                },
            )])),
        };
        self.cluster(inv, &scope)
            .outcome(node, workloads, wait)
            .await
    }

    pub(crate) async fn k3s_remove(
        &self,
        principal: &Principal,
        app: &str,
        preflight: bool,
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        let op = if preflight {
            "kube.remove_preflight"
        } else {
            "kube.remove"
        };
        let name = write::app(app)?;
        let named = json!({"type": "k3s_application", "app": app, "node": call.node});
        let (inv, scope) = self.k3s_scope(principal, op, named, call.node).await?;
        self.enforce_policy(op, None, if preflight { None } else { call.reason })?;
        let cluster = self.cluster(&inv, &scope);
        let node = cluster.node(call.node)?;
        let found = cluster.remove(&node, &name, None).await?;
        let _auth = self.authorize(principal, op, self.of_app(&node, &name, &found.namespaces))?;
        if preflight {
            return Ok(write::removed_body(&node, &name, &found));
        }
        let target = json!({"node": node, "app": name, "namespaces": found.namespaces,
                            "plan": found.digest});
        let reasons = vec![Reason::K3sDelete {
            node: node.clone(),
            objects: names(&[found.objects.clone(), found.claims.clone()].concat()),
        }];
        self.approve_k3s(principal, "homelab_k3s_remove", op, target, reasons)
            .await?;
        let git = self.state_git();
        let subject = format!("application {} removed", name.as_str());
        let change = write::Change {
            op: "remove",
            node: &node,
            subject: &subject,
        };
        let (done, changelog) = self
            .k3s_recorder(op, &git, &call)
            .run(
                change,
                cluster.remove(&node, &name, Some(found.digest.clone())),
            )
            .await?;
        let mut v = write::removed_body(&node, &name, &done);
        v["changelog"] = changelog;
        Ok(v)
    }

    /// The workload `name`, resolved in the caller's scope and authorized.
    async fn k3s_workload(
        &self,
        principal: &Principal,
        op: &'static str,
        name: &str,
        kind: Option<write::WorkloadKind>,
        node: Option<&str>,
    ) -> Result<(Inventory, Workload, Authorized<InNamespaces>), HlError> {
        let named = json!({"type": "k3s_workload", "workload": name, "node": node});
        let (inv, scope) = self.k3s_scope(principal, op, named, node).await?;
        let w = self
            .cluster(&inv, &scope)
            .workload(name, kind, node)
            .await?;
        let subject = InNamespaces {
            node: w.node.clone(),
            namespaces: vec![w.workload.namespace.clone()],
            what: format!("{} {}", w.kind.as_str(), w.workload.name),
        };
        let auth = self.authorize(principal, op, subject)?;
        Ok((inv, w, auth))
    }

    pub(crate) async fn k3s_scale(
        &self,
        principal: &Principal,
        workload: &str,
        kind: Option<write::WorkloadKind>,
        action: write::ScaleAction,
        wait_seconds: Option<u32>,
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        const OP: &str = "kube.scale";
        let wait = write::wait(wait_seconds)?;
        self.enforce_policy(OP, None, call.reason)?;
        let (inv, w, _auth) = self
            .k3s_workload(principal, OP, workload, kind, call.node)
            .await?;
        let target = json!({"node": w.node, "workload": w.label(), "action": action});
        let scope = scope(principal, OP);
        let (mut reasons, mut note) = (Vec::new(), None);
        if write::starts(action) {
            let called = BTreeSet::from([w.workload.name.clone()]);
            let cluster = self.cluster(&inv, &scope);
            let (beside, n) = self
                .beside_compose(principal, cluster, &w.node, &called)
                .await?;
            reasons.extend(beside);
            note = n;
        }
        self.approve_k3s(principal, "homelab_k3s_scale", OP, target.clone(), reasons)
            .await?;
        let git = self.state_git();
        let verb = write::action_word(action);
        let subject = format!("{}: {verb}", w.label());
        let change = write::Change {
            op: "scale",
            node: &w.node,
            subject: &subject,
        };
        let (done, changelog) = self
            .k3s_recorder(OP, &git, &call)
            .run(change, async {
                let cluster = self.cluster(&inv, &scope);
                match cluster.scale(&w, action, false).await {
                    Err(e) => {
                        // The claims go with the pods: the owner says so.
                        let Some(claims) = write::claims_of(&e) else {
                            return Err(e);
                        };
                        let reasons = vec![Reason::K3sDelete {
                            node: w.node.clone(),
                            objects: names(&claims),
                        }];
                        self.approve_k3s(principal, "homelab_k3s_scale", OP, target, reasons)
                            .await?;
                        cluster.scale(&w, action, true).await
                    }
                    done => done,
                }
            })
            .await?;
        let mut body = write::scale_body(&w, action, &done, changelog);
        if let Some(n) = note {
            body["compose_note"] = json!(n);
        }
        let object = w.object();
        self.k3s_after(principal, &inv, &w.node, &[object], wait)
            .await
            .attach(&mut body);
        Ok(body)
    }

    pub(crate) async fn k3s_exec(
        &self,
        principal: &Principal,
        pod: &str,
        argv: &[String],
        timeout_secs: Option<u32>,
        max_output_bytes: Option<u32>,
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        const OP: &str = "kube.exec";
        let req =
            hlctrl_core::node_ops::exec_request(argv, None, None, timeout_secs, max_output_bytes)?;
        let named = json!({"type": "k3s_pod", "pod": pod, "node": call.node});
        let (inv, all) = self.k3s_scope(principal, OP, named, call.node).await?;
        let k: KubeContainer = self.cluster(&inv, &all).container(pod, call.node).await?;
        let auth = self.authorize(principal, OP, Pod(k))?;
        self.enforce_policy(OP, None, call.reason)?;
        let k = &auth.0;
        self.note_argv(OP, json!(auth.targets()), argv);
        let target = json!({"node": k.node, "pod": k.qualified(), "argv": argv});
        let reasons = self.privileged_reason(k.privileged, k.qualified());
        self.approve_k3s(principal, "homelab_k3s_exec", OP, target, reasons)
            .await?;
        let scope = scope_at(principal, OP, &k.node, &k.namespace);
        let git = self.state_git();
        let subject = write::command_subject(&k.qualified(), argv);
        let change = write::Change {
            op: "exec",
            node: &k.node,
            subject: &subject,
        };
        let (out, changelog) = self
            .k3s_recorder(OP, &git, &call)
            .run(change, self.cluster(&inv, &scope).exec(k, req))
            .await?;
        Ok(write::exec_body(k, &out, changelog))
    }

    /// `homelab_check` of a workload, `<namespace>/<name>`.
    pub(crate) async fn k3s_check(
        &self,
        principal: &Principal,
        workload: &str,
        node: Option<&str>,
        registry: bool,
    ) -> Result<hlctrl_compose::checker::ProjectCheck, HlError> {
        const OP: &str = "compose.check";
        let registry = registry
            .then(hlctrl_compose::registry::RegistryClient::from_env)
            .transpose()
            .map_err(|e| HlError::Config(hlctrl_core::error::error_chain(&e)))?;
        let (inv, w, _auth) = self
            .k3s_workload(principal, OP, workload, None, node)
            .await?;
        let scope = scope(principal, OP);
        let cluster = self.cluster(&inv, &scope);
        hlctrl_compose::k3s::check_workload(&cluster, &w, registry.as_ref()).await
    }

    pub(crate) async fn k3s_create(
        &self,
        principal: &Principal,
        spec: &scaffold::AppSpec,
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        const OP: &str = "kube.create";
        let name = write::app(&spec.app)?;
        spec.manifests()?;
        let named = json!({"type": "k3s_application", "app": name, "node": call.node});
        let (inv, scope) = self.k3s_scope(principal, OP, named, call.node).await?;
        self.enforce_policy(OP, None, call.reason)?;
        let cluster = self.cluster(&inv, &scope);
        let node = cluster.node(call.node)?;
        let namespaces = [spec.namespace.clone()];
        let _auth = self.authorize(principal, OP, self.of_app(&node, &name, &namespaces))?;
        let target = json!({"node": node, "app": name, "namespace": spec.namespace,
                            "manifests": spec.manifests()?});
        self.approve_k3s(principal, "homelab_k3s_create", OP, target, Vec::new())
            .await?;
        let git = self.state_git();
        let subject = scaffold::created_subject(&name);
        let change = write::Change {
            op: "create",
            node: &node,
            subject: &subject,
        };
        let (done, changelog) = self
            .k3s_recorder(OP, &git, &call)
            .run(change, cluster.create(&node, spec))
            .await?;
        scaffold::created_body(&node, spec, &done, changelog)
    }

    pub(crate) async fn k3s_pull(
        &self,
        principal: &Principal,
        workload: &str,
        kind: Option<write::WorkloadKind>,
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        const OP: &str = "kube.pull";
        self.enforce_policy(OP, None, call.reason)?;
        let (inv, w, _auth) = self
            .k3s_workload(principal, OP, workload, kind, call.node)
            .await?;
        let target = json!({"node": w.node, "workload": w.label()});
        self.approve_k3s(principal, "homelab_k3s_pull", OP, target, Vec::new())
            .await?;
        let scope = scope(principal, OP);
        let done = self.cluster(&inv, &scope).pull(&w).await?;
        let changelog = self.k3s_images_entry(OP, "pull", &w, &done, &call).await?;
        Ok(write::pull_body(&w, &done, changelog))
    }

    /// The entry of images that reached k3s.
    async fn k3s_images_entry(
        &self,
        key: &'static str,
        op: &'static str,
        w: &Workload,
        done: &write::KubeImagesResult,
        call: &Call<'_>,
    ) -> Result<Value, HlError> {
        let (git, subject) = (self.state_git(), write::images_subject(w, done));
        let change = write::Change {
            op,
            node: &w.node,
            subject: &subject,
        };
        let ((), changelog) = self
            .k3s_recorder(key, &git, call)
            .run(change, async { Ok(()) })
            .await?;
        Ok(changelog)
    }

    /// Build a workload's images as the compose project `service` says. A
    /// grant needs `compose.rebuild` on the project beside `kube.build` on
    /// the namespace.
    pub(crate) async fn k3s_build(
        &self,
        principal: &Principal,
        workload: &str,
        kind: Option<write::WorkloadKind>,
        service: &str,
        opts: hlctrl_compose::model::BuildOpts,
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        const OP: &str = "kube.build";
        self.enforce_policy(OP, None, call.reason)?;
        let (inv, w, _auth) = self
            .k3s_workload(principal, OP, workload, kind, call.node)
            .await?;
        let (_, built_as) = self
            .compose_target(principal, "compose.rebuild", service, Some(&w.node), &[])
            .await?;
        let project = built_as.project.project.clone();
        // The build runs what the compose project says, and the helper records
        // its render as the project's baseline: the gates of a rebuild.
        let at = &built_as.project;
        let (standards, check) = self
            .run_standards(principal, &inv, at, &built_as.caller())
            .await?
            .unzip();
        let mut shown = json!({"node": w.node, "workload": w.label(), "project": project});
        crate::approval::content::with_standards(&mut shown, standards.as_ref());
        let approved = if matches!(principal, Principal::Operator { .. }) {
            const TOOL: &str = "homelab_k3s_build";
            let why = Vec::new();
            let all = &[];
            let asked = self.approve_compose_render(
                principal, &inv, at, TOOL, OP, shown, None, all, why, check,
            );
            let approved = asked.await?;
            self.settle_approval(principal).await?;
            approved
        } else {
            self.approve_k3s(principal, "homelab_k3s_build", OP, shown, Vec::new())
                .await?;
            None
        };
        let entry = inv.get(&w.node).ok_or_else(|| HlError::UnknownNode {
            node: w.node.clone(),
        })?;
        let target = hlctrl_compose::model::ComposeTarget::new(
            &w.node,
            &project,
            &entry.ssh_host,
            &self.cfg.deploy_user,
            "",
            principal.caller_role(),
        );
        let scope = scope_at(principal, OP, &w.node, &w.workload.namespace);
        let cluster = self.cluster(&inv, &scope);
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        // The result keeps the tail of the output; the events are not shown.
        let drain = async { while rx.recv().await.is_some() {} };
        let run = hlctrl_compose::k3s::build(self.runner.as_ref(), &cluster, &w, &target, opts, tx);
        let (built, ()) = tokio::join!(run, drain);
        let built = built?;
        let changelog = match &built.loaded {
            Some(done) => self.k3s_images_entry(OP, "build", &w, done, &call).await?,
            None => json!({"logged": false, "reason": "not_run"}),
        };
        let mut body = hlctrl_compose::k3s::build_body(&w, &built, changelog);
        if let Some(r) = &standards {
            body["standards"] = r.to_value();
        }
        if !built.build.success {
            return Ok(body);
        }
        // The helper has recorded the render it built, as of a rebuild.
        match self.record_approved(approved, call.reason).await {
            Some(r) => r.attach(&mut body),
            None if matches!(principal, Principal::Operator { .. }) => {
                if let Ok(project) = hlctrl_priv::proto::types::ProjectName::parse(&project) {
                    let host = &entry.ssh_host;
                    let tool = "homelab_k3s_build";
                    body["history"] = self
                        .baseline_history(&w.node, host, &project, tool, call.reason)
                        .await;
                }
            }
            None => {}
        }
        Ok(body)
    }

    pub(crate) async fn k3s_copy_in(
        &self,
        principal: &Principal,
        pod: &str,
        req: hlctrl_core::node_ops::CopyInRequest,
        bytes: &[u8],
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        const OP: &str = "kube.copy_in";
        let named = json!({"type": "k3s_pod", "pod": pod, "node": call.node});
        let (inv, all) = self.k3s_scope(principal, OP, named, call.node).await?;
        let k: KubeContainer = self.cluster(&inv, &all).container(pod, call.node).await?;
        let auth = self.authorize(principal, OP, Pod(k))?;
        self.enforce_policy(OP, None, call.reason)?;
        let k = &auth.0;
        let target = json!({"node": k.node, "pod": k.qualified(), "path": req.path.as_str(),
                            "size": req.size.get(), "sha256": req.sha256.as_str(),
                            "overwrite": req.overwrite});
        let reasons = self.privileged_reason(k.privileged, k.qualified());
        self.approve_k3s(principal, "homelab_k3s_copy_in", OP, target, reasons)
            .await?;
        let scope = scope_at(principal, OP, &k.node, &k.namespace);
        hlctrl_core::node_ops::run_recorded_copy_in(
            &self.cfg,
            &self.state_git(),
            &self.state_guard,
            "k3s",
            call.reason,
            self.entry_mode(
                PolicyKey {
                    op: OP,
                    project: None,
                },
                call.changelog,
            ),
            self.cluster(&inv, &scope).copy_in(k, req, bytes),
        )
        .await
    }

    /// The command a call runs, in its audit row.
    fn note_argv(&self, op: &'static str, targets: Value, argv: &[String]) {
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        let (argv, cut) = crate::exec_recorded_argv(&argv);
        let mut noted = json!({"targets": targets, "argv": argv});
        if cut {
            noted["argv_truncated"] = json!(true);
        }
        crate::audit::note_allowed(op, noted);
    }

    pub(crate) async fn k3s_job_start(
        &self,
        principal: &Principal,
        workload: &str,
        kind: Option<write::WorkloadKind>,
        container: Option<&str>,
        argv: &[String],
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        const OP: &str = "kube.job";
        let args = write::job_argv(argv)?;
        self.enforce_policy(OP, None, call.reason)?;
        let (inv, w, auth) = self
            .k3s_workload(principal, OP, workload, kind, call.node)
            .await?;
        self.note_argv(OP, json!(auth.targets()), argv);
        let target = json!({"node": w.node, "workload": w.label(), "container": container,
                            "argv": argv});
        let mut reasons = self.privileged_reason(w.workload.privileged, w.label());
        let scope = scope_at(principal, OP, &w.node, &w.workload.namespace);
        let called = BTreeSet::from([w.workload.name.clone()]);
        let (beside, note) = self
            .beside_compose(principal, self.cluster(&inv, &scope), &w.node, &called)
            .await?;
        reasons.extend(beside);
        self.approve_k3s(principal, "homelab_k3s_job_start", OP, target, reasons)
            .await?;
        let git = self.state_git();
        let subject = write::command_subject(&format!("job of {}", w.label()), argv);
        let change = write::Change {
            op: "job",
            node: &w.node,
            subject: &subject,
        };
        let (job, changelog) = self
            .k3s_recorder(OP, &git, &call)
            .run(
                change,
                self.cluster(&inv, &scope).job_start(&w, container, args),
            )
            .await?;
        let mut body = write::job_body(&w.node, &job, changelog);
        if let Some(n) = note {
            body["compose_note"] = json!(n);
        }
        Ok(body)
    }

    fn of_job(&self, node: &str, job: &KubeJob) -> InNamespaces {
        InNamespaces {
            node: node.to_string(),
            namespaces: vec![job.namespace.clone()],
            what: format!("Job {}", job.name),
        }
    }

    pub(crate) async fn k3s_job_status(
        &self,
        principal: &Principal,
        job: Option<&str>,
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        const OP: &str = "kube.job_read";
        let named = json!({"type": "k3s_job", "job": job, "node": call.node});
        let (inv, scope) = self.k3s_scope(principal, OP, named, call.node).await?;
        self.enforce_policy(OP, None, None)?;
        let cluster = self.cluster(&inv, &scope);
        let node = cluster.node(call.node)?;
        let jobs = match job {
            Some(j) => vec![cluster.job(&node, j).await?],
            None => cluster.jobs(&node).await?,
        };
        let mut shown = Vec::new();
        for j in jobs {
            let t = object(&node, &j.namespace, format!("Job {}", j.name));
            if permits(principal, OP, &t) {
                self.authorize(principal, OP, self.of_job(&node, &j))?;
                shown.push(j);
            }
        }
        Ok(json!({"node": node, "jobs": shown}))
    }

    pub(crate) async fn k3s_job_remove(
        &self,
        principal: &Principal,
        job: &str,
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        const OP: &str = "kube.job_remove";
        let named = json!({"type": "k3s_job", "job": job, "node": call.node});
        let (inv, scope) = self.k3s_scope(principal, OP, named, call.node).await?;
        self.enforce_policy(OP, None, call.reason)?;
        let cluster = self.cluster(&inv, &scope);
        let node = cluster.node(call.node)?;
        let found = cluster.job(&node, job).await?;
        self.authorize(principal, OP, self.of_job(&node, &found))?;
        let target = json!({"node": node, "job": job, "state": found.state});
        self.approve_k3s(principal, "homelab_k3s_job_remove", OP, target, Vec::new())
            .await?;
        let git = self.state_git();
        let subject = format!("job {job} removed");
        let change = write::Change {
            op: "job_remove",
            node: &node,
            subject: &subject,
        };
        let (gone, changelog) = self
            .k3s_recorder(OP, &git, &call)
            .run(change, cluster.job_remove(&node, &found))
            .await?;
        Ok(json!({"node": node, "removed": gone, "changelog": changelog}))
    }

    /// Add to a removal's preflight the k3s workloads that mount `paths`, of
    /// those the caller may look at ([`hlctrl_core::kube::note_path_users`]).
    pub(crate) async fn note_k3s_users(
        &self,
        principal: &Principal,
        node: &str,
        paths: &[&str],
        body: &mut Value,
    ) -> Result<(), HlError> {
        let scope = scope(principal, "service.which");
        let inv = self.load_inventory().await?;
        let runner = self.runner.as_ref();
        hlctrl_core::kube::note_path_users(runner, &inv, &self.cfg, &scope, node, paths, body)
            .await;
        Ok(())
    }

    /// Before k3s starts what is called one of `names` on `node`: what to ask
    /// the owner when a compose project of that name runs there. A tenant,
    /// who cannot answer for it, is refused. When docker cannot be looked at
    /// the call goes on, with the warning this returns.
    async fn beside_compose(
        &self,
        principal: &Principal,
        cluster: Cluster<'_>,
        node: &str,
        names: &BTreeSet<String>,
    ) -> Result<(Option<Reason>, Option<String>), HlError> {
        let projects = match cluster.compose_running(node, names).await {
            Ok(p) => p,
            Err(e) => {
                return Ok((
                    None,
                    Some(format!(
                        "docker on {node} could not be asked whether compose runs it too: {}",
                        hlctrl_core::error::error_chain(&e)
                    )),
                ));
            }
        };
        if projects.is_empty() {
            return Ok((None, None));
        }
        if matches!(principal, Principal::Grant(_)) {
            return Err(write::runs_in_compose(node, &projects));
        }
        let node = node.to_string();
        Ok((Some(Reason::RunsInCompose { node, projects }), None))
    }

    /// Add to a rollback's answer the k3s workloads that mount the dataset.
    pub(crate) async fn note_k3s_dataset_users(
        &self,
        principal: &Principal,
        node: &str,
        dataset: &hlctrl_priv::proto::zfs_ops::Dataset,
        body: &mut Value,
    ) -> Result<(), HlError> {
        let scope = scope(principal, "service.which");
        let inv = self.load_inventory().await?;
        let runner = self.runner.as_ref();
        hlctrl_core::kube::note_dataset_users(runner, &inv, &self.cfg, &scope, node, dataset, body)
            .await;
        Ok(())
    }

    /// Before compose starts `project` on a node that runs k3s: whether k3s
    /// runs it already. The owner is asked; a tenant, who cannot answer for
    /// what runs outside its projects, is refused. When k3s cannot be looked
    /// at the call goes on, with the warning this returns.
    pub(crate) async fn compose_beside_k3s(
        &self,
        principal: &Principal,
        tool: &str,
        op: &str,
        inv: &Inventory,
        node: &str,
        project: &str,
    ) -> Result<Option<String>, HlError> {
        if !inv.get(node).is_some_and(|e| e.kubernetes) {
            return Ok(None);
        }
        // Whatever the caller may look at: it is told only that there is a
        // conflict, and the owner which workloads.
        let admin = Scope::Admin;
        let running = match self.cluster(inv, &admin).running_as(node, project).await {
            Ok(r) => r,
            Err(e) => {
                return Ok(Some(format!(
                    "{node} runs k3s, which could not be asked whether it runs {project} too: {}",
                    hlctrl_core::error::error_chain(&e)
                )));
            }
        };
        if running.is_empty() {
            return Ok(None);
        }
        if matches!(principal, Principal::Grant(_)) {
            return Err(write::runs_on_k3s(node, project, &[]));
        }
        if self.policy.current().approval().tool_mode(tool) == ToolMode::Never {
            return Ok(Some(format!(
                "k3s on {node} runs {project} too: {}",
                running.join(", ")
            )));
        }
        let target = json!({"node": node, "project": project});
        let reason = Reason::RunsOnK3s {
            node: node.to_string(),
            project: project.to_string(),
            workloads: running,
        };
        self.require_approval(
            principal,
            ApprovalRequest {
                tool: tool.to_string(),
                op: op.to_string(),
                target_label: "Target",
                target: target.as_object().cloned().unwrap_or_default(),
                reasons: vec![reason],
            },
        )
        .await?;
        Ok(None)
    }
}
