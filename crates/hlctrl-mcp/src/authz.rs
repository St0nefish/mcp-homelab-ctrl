//! Authorization of tool calls: the one place a grant's scope is decided, and
//! the only path from a tool handler to what a grantable tool does.
//!
//! # The witness
//!
//! [`Authorized<T>`] is proof that an op was authorized for the call being
//! served on a resolved subject `T` (a project, a container, a file, a
//! dataset, a node, the global scope). Its constructor is private to this
//! module and reached only through [`HomelabServer::authorize`], which notes
//! the decision for the audit log and refuses a grant whose rules do not
//! cover every target the subject resolves to ([`Subject::targets`]). An
//! operator is always authorized.
//!
//! Every action a grantable tool performs on a node or in the state
//! database takes the witness as a parameter: the wrappers here around
//! `hlctrl_core`'s node operations, and the mcp-side actions themselves
//! (`ReportLog::add`). A handler holding no witness has no way to reach
//! them. The infra-issue client is `hlctrl_core::infra_issue`'s, shared
//! with the CLI and so taking no witness; the server holds it only as a
//! [`GatedInfraIssues`], whose actions take the witness; so is the Loki
//! client, held as a [`GatedLoki`]. A list tool reaches its items through a
//! [`ListGate`] instead, whose wrappers filter every item through the gate.
//!
//! # What a grant learns
//!
//! A grant is a whitelist: what no rule names is neither allowed nor
//! discoverable. So
//!
//! 1. **Before any node is asked**, a call is checked against the spec by
//!    name alone (the node it names, the dataset or pool name, the mountpoint,
//!    the properties) and refused when no rule could cover it. Discovery for a
//!    grant asks only the nodes its rules name for the op.
//! 2. **A name acts on everything it denotes.** An action tool resolves the
//!    caller's name exactly as for an operator (exact matching only), and
//!    every match must be in scope ([`HomelabServer::require_in_scope`]):
//!    a project's name denotes all of its containers, so a grant covering
//!    one of them is refused that name rather than handed the one it covers.
//!    Only then is the name resolved to one target, and an ambiguity, whose
//!    candidates are then all in scope, reaches the grant as it reaches an
//!    operator. A list tool instead filters per item ([`ListGate`]).
//! 3. **Before authorization**, every other failure that would tell whether
//!    something exists — not found, unknown node, denied by the node's path
//!    guard — becomes the same refusal ([`HomelabServer::conceal`]).
//! 4. **The refusal** is one shape for out-of-scope and nonexistent alike:
//!    `forbidden_by_grant` with the op and no target
//!    ([`HlError::ForbiddenByGrant`]). The audit log keeps the real reason
//!    and what was named or resolved.
//!
//! Once the witness exists the target is in scope, and the action's own
//! errors reach the grant as they are. An operator's calls behave exactly as
//! without grants: every check here passes, and every error is the original.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use hlctrl_core::HlError;
use hlctrl_core::caller::CallerRole;
use hlctrl_core::changelog::{
    ChangelogAddParams, ChangelogFilter, changelog_add, changelog_list, changelog_show,
};
use hlctrl_core::compose_read;
use hlctrl_core::discovery::{self, NameMatch, StatusScope};
use hlctrl_core::files::apply::FileEdit;
use hlctrl_core::files::attrs::AttrRequest;
use hlctrl_core::files::change::{AttrsChange, FileChange, change_attrs, edit_file, write_whole};
use hlctrl_core::files::list::list_dir_filtered;
use hlctrl_core::files::read::read_file;
use hlctrl_core::files::remove as file_remove;
use hlctrl_core::files::secret_check::{SecretCheck, secret_check};
use hlctrl_core::files::secrets::{
    CopyRequest, DeleteRequest, EnvKey, GenerateRequest, SecretDeletePreflight, SecretDeleted,
    SecretWrite, list_secrets, secret_copy_matched, secret_delete_matched, secret_delete_preflight,
    secret_generate_matched, secret_set_matched,
};
use hlctrl_core::files::target::{
    FileAddress, FileSelector, ResolvedFile, resolve_dir_matched, resolve_file_matched,
    resolve_root_file,
};
use hlctrl_core::fs::btrfs::BtrfsManager;
use hlctrl_core::fs::btrfs_target::{self, BtrfsSnapshotPath, SubvolumePath};
use hlctrl_core::fs::capability::Capability;
use hlctrl_core::fs::destroy::DestroyOptions;
use hlctrl_core::fs::guard::Operation;
use hlctrl_core::fs::path::DatasetName;
use hlctrl_core::fs::zfs::ZfsManager;
use hlctrl_core::fs::zfs_mutate::CreateRequest;
use hlctrl_core::fs::{report, resolve};
use hlctrl_core::inspect::inspect_of;
use hlctrl_core::inventory::Inventory;
use hlctrl_core::kube;
use hlctrl_core::logs::{ContainerLogs, HostLogs, read_container_logs, read_host_logs};
use hlctrl_core::node_ops;
use hlctrl_core::op_target::OpTarget;
use hlctrl_core::priv_client::proto::ops::Holder;
use hlctrl_core::priv_client::proto::types::RootName;
use hlctrl_core::priv_client::proto::zfs_ops::{
    Dataset, HoldTag, SetProp, SnapshotName, ZfsDepthN,
};
use hlctrl_core::resolver::OpRef;
use hlctrl_core::resolver::op_cli::OpResolver;
use hlctrl_core::resolver::transform::SecretTransform;
use hlctrl_core::ssh::SshRunner;
use hlctrl_core::types::ServiceMatch;
use hlctrl_core::verify::PostState;
use serde_json::{Value, json};
use tracing::warn;

use crate::HomelabServer;
use crate::principal::{self, Principal};

/// Why a lifecycle verb on this server's own service is refused for every
/// caller (design record F1).
const SELF_LIFECYCLE_WHY: &str = "stopping or recreating the server's own container kills the \
     process running the operation, and the node helper then kills compose half-way. Run \
     `hlctrl compose` from a workstation, or redeploy through a published release";
use crate::{audit, grants};

/// The op key of `homelab_compose_remove` with `preflight: true`. Its own key,
/// so a grant that may remove a project does not thereby learn what a removal
/// of it would do: the rule has to list this one.
pub(crate) const COMPOSE_REMOVE_PREFLIGHT_OP: &str = "compose.remove_preflight";

// ---------------------------------------------------------------------------
// The witness
// ---------------------------------------------------------------------------

/// Proof that `op` was authorized, for the call being served, on the
/// resolved subject it carries. Only [`HomelabServer::authorize`] makes one.
/// Reading the subject is free ([`std::ops::Deref`]); acting on it goes
/// through the functions of this module that take the witness.
#[derive(Debug)]
pub(crate) struct Authorized<T> {
    op: &'static str,
    subject: T,
    /// The role of the principal it was authorized for, with the allowance
    /// resolved for this subject (`crate::role::caller_for`): what every
    /// helper request the action makes carries.
    caller: CallerRole,
}

impl Authorized<Project> {
    /// The project this witness authorizes an action on.
    pub(crate) fn project(&self) -> &hlctrl_core::types::ServiceMatch {
        &self.subject.0
    }
}

impl<T> Authorized<T> {
    /// The op this witness authorizes.
    pub(crate) fn op(&self) -> &'static str {
        self.op
    }

    /// Who the action runs for.
    pub(crate) fn caller(&self) -> CallerRole {
        self.caller.clone()
    }

    /// Fail unless this witness authorizes `op`: an action takes only the
    /// witness of its own op.
    pub(crate) fn require(&self, op: &str) -> Result<(), HlError> {
        if self.op == op {
            Ok(())
        } else {
            Err(HlError::denied(format!(
                "internal: an authorization for {} cannot be used for {op}",
                self.op
            )))
        }
    }
}

impl<T: Subject> Authorized<T> {
    /// What the audit row records for this decision: the subject's
    /// [`Subject::audit`] value, else its one target (an array of them when
    /// it has several).
    fn audit_value(&self) -> Value {
        self.subject
            .audit()
            .unwrap_or_else(|| match self.subject.targets().as_slice() {
                [one] => json!(one),
                many => json!(many),
            })
    }
}

/// Note, for the audit row, that one call acts on two authorized subjects
/// (`file.rename`, `secret.copy`): `{"type": "pair", "from", "to"}`, each
/// side as its own decision recorded it. Noted last, so the row names both
/// sides rather than only the destination ([`audit::AuditRecord::for_call`]).
fn note_pair<A: Subject, B: Subject>(from: &Authorized<A>, to: &Authorized<B>) {
    audit::note_allowed(
        from.op,
        json!({"type": "pair", "from": from.audit_value(), "to": to.audit_value()}),
    );
}

impl<T> std::ops::Deref for Authorized<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.subject
    }
}

/// Something a call resolved to, which an op is authorized on: every target
/// it resolves to must be covered.
pub(crate) trait Subject {
    fn targets(&self) -> Vec<OpTarget>;

    /// What the audit row records for the decision, when one value says
    /// more than the targets do; `None` notes each target.
    fn audit(&self) -> Option<Value> {
        None
    }

    /// Take the caller [`HomelabServer::authorize`] resolved for this
    /// subject (a grant's allowance for the projects it concerns), for a
    /// subject that carries a role of its own and judges content with it.
    /// The default carries none.
    fn adopt_caller(&mut self, _caller: &CallerRole) {}

    /// The containers the subject resolved, with their compose services:
    /// what a grant's container rule allowance is resolved against
    /// (`crate::role`). None for a subject that names no container.
    fn containers(&self) -> Vec<&ServiceMatch> {
        Vec::new()
    }
}

/// A compose project location, as discovery resolved it.
#[derive(Debug, Clone)]
pub(crate) struct Project(pub ServiceMatch);

/// A compose call's subject: the project location discovery resolved, the
/// compose services the call names (none: the whole project), and what it
/// was authorized on.
#[derive(Debug, Clone)]
pub(crate) struct Compose {
    pub project: ServiceMatch,
    pub services: Vec<String>,
    pub scope: ComposeScope,
}

/// What a compose call is authorized on.
#[derive(Debug, Clone)]
pub(crate) enum ComposeScope {
    /// The project (a project or node rule, or an operator).
    Project,
    /// The containers of the named services and of `dependencies`, the
    /// services an `up` or `start` brings up with them (container rules).
    Containers {
        dependencies: Vec<String>,
        containers: Vec<ServiceMatch>,
    },
}

/// One container, as discovery resolved it.
#[derive(Debug, Clone)]
pub(crate) struct Container(pub ServiceMatch);

/// One k3s container, as discovery resolved it.
#[derive(Debug, Clone)]
pub(crate) struct Pod(pub kube::KubeContainer);

/// An inventory node, by the name the call gave.
#[derive(Debug, Clone)]
pub(crate) struct Node(pub String);

/// The global scope: nothing node-side.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Global;

/// A dataset its node listed, with that node's manager.
pub(crate) struct ZfsDataset {
    pub name: DatasetName,
    pub mgr: ZfsManager,
    pub node: String,
}

/// A snapshot whose dataset its node listed.
pub(crate) struct ZfsSnapshot {
    pub snapshot: SnapshotName,
    pub mgr: ZfsManager,
    pub node: String,
}

/// A dataset a create would make (its listed parent and the new last
/// component), the request, and the node's manager.
pub(crate) struct NewZfsDataset {
    pub would_be: DatasetName,
    pub req: CreateRequest,
    pub mgr: ZfsManager,
    pub node: String,
}

/// A btrfs subvolume, named by its absolute path on its node, with that
/// node's manager. Unlike a ZFS dataset it is not listed first: the helper
/// itself refuses a path that is not a subvolume.
pub(crate) struct BtrfsSubvolume {
    pub path: SubvolumePath,
    pub mgr: BtrfsManager,
    pub node: String,
}

/// A `pre-` snapshot of a btrfs subvolume; authorized on its subvolume.
pub(crate) struct BtrfsSnapshot {
    pub snapshot: BtrfsSnapshotPath,
    pub mgr: BtrfsManager,
    pub node: String,
}

fn project_of(m: &ServiceMatch) -> OpTarget {
    OpTarget::Project {
        node: m.node.clone(),
        project: m.project.clone(),
        root: m.root.clone(),
    }
}

fn container_of(m: &ServiceMatch) -> OpTarget {
    OpTarget::Container {
        node: m.node.clone(),
        project: m.project.clone(),
        container: m.container.clone(),
        root: m.root.clone(),
    }
}

/// Drop, from every `next` list in `v`, the calls of tools a grant may not
/// make (an operator keeps them all).
fn keep_next(principal: &Principal, v: &mut Value) {
    fn walk(spec: &grants::GrantSpec, v: &mut Value) {
        match v {
            Value::Object(m) => {
                if let Some(Value::Array(calls)) = m.get_mut("next") {
                    calls.retain(|c| {
                        c.get("tool")
                            .and_then(Value::as_str)
                            .is_some_and(|t| crate::ops::grant_sees(t, spec))
                    });
                }
                for x in m.values_mut() {
                    walk(spec, x);
                }
            }
            Value::Array(a) => a.iter_mut().for_each(|x| walk(spec, x)),
            _ => {}
        }
    }
    if let Principal::Grant(g) = principal {
        walk(&g.spec, v);
    }
}
/// The policy root of each compose project, by node and then project name,
/// as the nodes' helpers enumerate them ([`discovery::project_roots`]).
type RootIndex = std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>;

fn dataset_of(node: &str, dataset: &str) -> OpTarget {
    OpTarget::Dataset {
        node: node.to_string(),
        dataset: dataset.to_string(),
    }
}

/// Number of `/`-separated components of a dataset name.
fn dataset_components(name: &str) -> u32 {
    u32::try_from(name.split('/').count()).unwrap_or(u32::MAX)
}

/// The `zfs list` depth, counted from the pool, that reaches `depth` levels
/// below every one of `prefixes` (a grant's dataset rules on the node):
/// `depth` itself when there are none (an operator, or a node rule). Never
/// more than the helper's exact-depth maximum unless `depth` already is.
fn grant_list_depth(prefixes: &[grants::DatasetPrefix], depth: u32) -> u32 {
    let deepest = prefixes
        .iter()
        .map(|p| dataset_components(p.as_str()) - 1)
        .max()
        .unwrap_or(0);
    deepest.saturating_add(depth).min(ZfsDepthN::MAX).max(depth)
}

/// How many levels `dataset` is below the nearest-to-the-pool of the
/// `prefixes` covering it; `None` when none covers it.
fn depth_below_prefix(prefixes: &[grants::DatasetPrefix], dataset: &str) -> Option<u32> {
    let own = dataset_components(dataset);
    prefixes
        .iter()
        .filter(|p| p.covers(dataset))
        .map(|p| own - dataset_components(p.as_str()))
        .min()
}

impl Subject for Project {
    fn targets(&self) -> Vec<OpTarget> {
        vec![project_of(&self.0)]
    }
}

impl Subject for Container {
    fn targets(&self) -> Vec<OpTarget> {
        vec![container_of(&self.0)]
    }

    fn containers(&self) -> Vec<&ServiceMatch> {
        vec![&self.0]
    }
}

/// The k3s scope of a read already authorized on `k`: its namespace alone,
/// for a caller that is not the admin.
fn of_pod(caller: CallerRole, k: &kube::KubeContainer) -> kube::Scope {
    use hlctrl_core::priv_client::proto::kube_ops::Namespace;
    use hlctrl_core::priv_client::proto::kube_write::KubeTenant;
    match caller {
        CallerRole::Admin => kube::Scope::Admin,
        CallerRole::Tenant(_) => kube::Scope::Tenant(BTreeMap::from([(
            k.node.clone(),
            KubeTenant {
                namespaces: Namespace::parse(&k.namespace).into_iter().collect(),
                exec_privileged: false,
            },
        )])),
    }
}

/// What [`HomelabServer::pod_target`] found.
#[derive(Default)]
pub(crate) struct PodTarget {
    /// `None` when the read is Docker's.
    pub(crate) pod: Option<(Inventory, Authorized<Pod>)>,
    /// What the resolution could not see ([`kube::ReadTarget::notes`]).
    pub(crate) notes: Vec<String>,
}

impl Subject for Pod {
    fn targets(&self) -> Vec<OpTarget> {
        vec![OpTarget::Pod {
            node: self.0.node.clone(),
            namespace: self.0.namespace.clone(),
            pod: self.0.pod.clone(),
            container: self.0.container.clone(),
        }]
    }
}

impl Subject for Compose {
    fn targets(&self) -> Vec<OpTarget> {
        match &self.scope {
            ComposeScope::Project => vec![project_of(&self.project)],
            ComposeScope::Containers { containers, .. } => {
                containers.iter().map(container_of).collect()
            }
        }
    }

    fn containers(&self) -> Vec<&ServiceMatch> {
        match &self.scope {
            ComposeScope::Project => Vec::new(),
            ComposeScope::Containers { containers, .. } => containers.iter().collect(),
        }
    }

    /// The project, with the services named and, when container rules
    /// decided, the dependencies and every container acted on. A call on
    /// the whole project is the project target alone.
    fn audit(&self) -> Option<Value> {
        let mut v = json!(project_of(&self.project));
        if !self.services.is_empty() {
            v["services"] = json!(self.services);
        }
        if let ComposeScope::Containers {
            dependencies,
            containers,
        } = &self.scope
        {
            v["dependencies"] = json!(dependencies);
            v["containers"] = json!(
                containers
                    .iter()
                    .map(|c| c.container.as_str())
                    .collect::<Vec<_>>()
            );
        }
        Some(v)
    }
}

impl Subject for ResolvedFile {
    fn targets(&self) -> Vec<OpTarget> {
        vec![OpTarget::Path {
            node: self.node.clone(),
            project: self.project.as_ref().map(|p| p.as_str().to_string()),
            path: self.path.clone(),
            root: self.path_ref.as_root().map(|r| r.root.to_string()),
            rel_in_root: self.path_ref.as_root().map(|r| r.rel.to_string()),
        }]
    }

    /// A resolver builds the file with the principal's bare role (a
    /// grant's empty allowance); the content checks of a compose write
    /// read it, so it carries the allowance the witness resolved.
    fn adopt_caller(&mut self, caller: &CallerRole) {
        self.caller = caller.clone();
    }
}

impl Subject for Node {
    fn targets(&self) -> Vec<OpTarget> {
        vec![OpTarget::Node {
            node: self.0.clone(),
        }]
    }
}

impl Subject for Global {
    fn targets(&self) -> Vec<OpTarget> {
        vec![OpTarget::Global]
    }
}

impl Subject for ZfsDataset {
    fn targets(&self) -> Vec<OpTarget> {
        vec![dataset_of(&self.node, &self.name.to_string())]
    }
}

impl Subject for ZfsSnapshot {
    fn targets(&self) -> Vec<OpTarget> {
        vec![dataset_of(&self.node, &self.snapshot.dataset().to_string())]
    }
}

impl Subject for BtrfsSubvolume {
    fn targets(&self) -> Vec<OpTarget> {
        vec![dataset_of(&self.node, &self.path.to_string())]
    }
}

impl Subject for BtrfsSnapshot {
    fn targets(&self) -> Vec<OpTarget> {
        vec![dataset_of(
            &self.node,
            &self.snapshot.subvolume().to_string(),
        )]
    }
}

impl Subject for NewZfsDataset {
    fn targets(&self) -> Vec<OpTarget> {
        let mut t = vec![dataset_of(&self.node, &self.would_be.to_string())];
        if let Some(mp) = &self.req.params().mountpoint {
            t.push(OpTarget::Mountpoint {
                node: self.node.clone(),
                path: mp.as_str().to_string(),
            });
        }
        t
    }
}

// ---------------------------------------------------------------------------
// The list gate
// ---------------------------------------------------------------------------

/// The per-item decision of one list call. Every item a list tool returns
/// passes [`ListGate::keep`]; when the gate is dropped, the counts are noted
/// for the call's audit row (`allow (<n> filtered)`). Only
/// [`HomelabServer::list_gate`] makes one, and the list wrappers take it.
pub(crate) struct ListGate {
    principal: Principal,
    op: &'static str,
    shown: AtomicUsize,
    filtered: AtomicUsize,
    filtered_kinds: Mutex<BTreeSet<&'static str>>,
}

/// What a scoped caller's `homelab_drift` reads ([`HomelabServer::drift_scope`]):
/// a grant, or an OAuth operator restricted by `principals`.
#[derive(Debug, Default)]
pub(crate) struct DriftScope {
    /// The projects the gate keeps, each as `(node, project)`: a project of
    /// the same name on another node is not in scope.
    pub projects: BTreeSet<(String, String)>,
    /// The nodes they are on, in inventory order.
    pub nodes: Vec<String>,
    /// The caller each project (by node and name) is read for.
    pub callers: BTreeMap<(String, String), CallerRole>,
}

fn kind_name(t: &OpTarget) -> &'static str {
    match t {
        OpTarget::Project { .. } => "project",
        OpTarget::Container { .. } => "container",
        OpTarget::Pod { .. } => "pod",
        OpTarget::Namespace { .. } => "namespace",
        OpTarget::Path { .. } => "path",
        OpTarget::Dataset { .. } => "dataset",
        OpTarget::Mountpoint { .. } => "mountpoint",
        OpTarget::Node { .. } => "node",
        OpTarget::Global => "global",
    }
}

impl ListGate {
    /// Whether the item resolving to `target` is shown; counted either way.
    pub(crate) fn keep(&self, target: &OpTarget) -> bool {
        let kept = permits(&self.principal, self.op, target);
        if kept {
            self.shown.fetch_add(1, Ordering::Relaxed);
        } else {
            self.filtered.fetch_add(1, Ordering::Relaxed);
            self.filtered_kinds
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(kind_name(target));
        }
        kept
    }

    pub(crate) fn principal(&self) -> &Principal {
        &self.principal
    }

    /// Whether a deny rule of the caller's refusing this gate's op is on `node`.
    fn denies_on_node(&self, node: &str) -> bool {
        match &self.principal {
            Principal::Grant(g) => g.spec.denies_on_node(self.op, node),
            Principal::Operator { .. } => {
                match principal::client_limit().filter(|_| self.principal.is_oauth_operator()) {
                    Some(principal::ClientLimit::Rules(rules)) => {
                        rules.denies_on_node(self.op, node)
                    }
                    _ => false,
                }
            }
        }
    }

    fn grant(&self) -> Option<&grants::Grant> {
        match &self.principal {
            Principal::Grant(g) => Some(g),
            Principal::Operator { .. } => None,
        }
    }
}

impl Drop for ListGate {
    fn drop(&mut self) {
        let kinds: Vec<&str> = self
            .filtered_kinds
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .copied()
            .collect();
        let (shown, filtered) = (*self.shown.get_mut(), *self.filtered.get_mut());
        audit::note_listed(
            self.op,
            json!({"type": "list", "shown": shown, "filtered": filtered,
                   "filtered_kinds": kinds}),
            shown,
            filtered,
        );
    }
}

/// Whether [`permits`] scopes `principal` by rules: a grant, or an OAuth
/// operator with a `principals` client limit. An unrestricted operator is
/// not.
fn is_restricted(principal: &Principal) -> bool {
    match principal {
        Principal::Grant(_) => true,
        Principal::Operator { .. } => {
            principal.is_oauth_operator() && principal::client_limit().is_some()
        }
    }
}

/// Whether `principal` may perform `op` on `target`: an operator always
/// (but for a restricted OAuth client, which only what its `principals` rules
/// cover: [`principal::client_limit`]), a grant when one of its rules covers
/// it. The one exception to the whitelist: an op of an `every_grant` tool
/// (`crate::ops::every_grant_op`, the service-usage rules) on the global
/// scope, which every grant may perform because it reads compiled-in text and
/// reaches nothing a rule could scope.
pub(crate) fn permits(principal: &Principal, op: &str, target: &OpTarget) -> bool {
    match principal {
        Principal::Operator { .. } => {
            match principal::client_limit().filter(|_| principal.is_oauth_operator()) {
                Some(limit) => match limit {
                    principal::ClientLimit::Rules(rules) => {
                        matches!(target, OpTarget::Global) && crate::ops::every_grant_op(op)
                            || rules.allows(op, target)
                    }
                    principal::ClientLimit::Nothing => false,
                },
                _ => true,
            }
        }
        Principal::Grant(_)
            if matches!(target, OpTarget::Global) && crate::ops::every_grant_op(op) =>
        {
            true
        }
        Principal::Grant(g) => g.spec.allows(op, target),
    }
}

/// Whether a deny rule of the grant (or of a restricted client's `principals`
/// rules) refuses `op` on `target`, whatever the allow rules say. Never true
/// for an unrestricted operator. Where a call is already authorized and only
/// part of what it returns may be refused (the entries of a listing).
pub(crate) fn denied_by_rule(principal: &Principal, op: &str, target: &OpTarget) -> bool {
    match principal {
        Principal::Grant(g) => g.spec.denies(op, target),
        Principal::Operator { .. } => {
            match principal::client_limit().filter(|_| principal.is_oauth_operator()) {
                Some(principal::ClientLimit::Rules(rules)) => rules.denies(op, target),
                _ => false,
            }
        }
    }
}

/// Whether the caller may see an entry of the directory `dir` lists: `path`
/// is the entry's absolute path, `rel` its path relative to `dir`. A deny rule
/// that covers it hides it (judged as `op`).
fn entry_visible(
    principal: &Principal,
    op: &str,
    dir: &Authorized<ResolvedFile>,
    path: &str,
    rel: &str,
) -> bool {
    let dir_rel = dir.path_ref.as_root().map(|r| r.rel.to_string());
    let rel_in_root = dir_rel.as_ref().map(|d| match d.as_str() {
        "" | "." => rel.to_string(),
        d => format!("{d}/{rel}"),
    });
    let entry = |project: Option<String>| OpTarget::Path {
        node: dir.node.clone(),
        project,
        path: path.to_string(),
        root: dir.path_ref.as_root().map(|r| r.root.to_string()),
        rel_in_root: rel_in_root.clone(),
    };
    let listed_project = dir.project.as_ref().map(|p| p.as_str().to_string());
    // A directory above the projects (a policy root) lists entries of several
    // projects, and the listing knows none of them: an entry's project is the
    // first component below the root, as a root-named project rule reads a
    // path there ([`grants::Target::covers`]).
    let by_name = match (&listed_project, &rel_in_root) {
        (None, Some(rel)) => rel
            .split('/')
            .next()
            .filter(|c| !c.is_empty() && *c != ".")
            .map(|c| entry(Some(c.to_string()))),
        _ => None,
    };
    !denied_by_rule(principal, op, &entry(listed_project))
        && !by_name
            .as_ref()
            .is_some_and(|t| denied_by_rule(principal, op, t))
}

/// Whether a deny rule of the caller's refusing `op` on `node` names a project
/// or a policy root (a grant's, or a restricted client's): what a call that
/// can name only a path cannot judge, and is refused for rather than guessed.
fn project_scope_denied(principal: &Principal, op: &str, node: &str) -> bool {
    match principal {
        Principal::Grant(g) => g.spec.denies_project_scope_on_node(op, node),
        Principal::Operator { .. } => {
            match principal::client_limit().filter(|_| principal.is_oauth_operator()) {
                Some(principal::ClientLimit::Rules(rules)) => {
                    rules.denies_project_scope_on_node(op, node)
                }
                _ => false,
            }
        }
    }
}

/// Why [`permits`] refused `op` on `target`, for the audit row: a deny rule
/// of the grant (or of a restricted client's `principals` rules) covers it,
/// or no allow rule does. The caller is told neither: both are the uniform
/// `forbidden_by_grant`.
pub(crate) fn refusal_reason(principal: &Principal, op: &str, target: &OpTarget) -> &'static str {
    // A deny that covers the target is the reason when an allow rule would
    // have admitted it; a target no allow rule covers is out of scope either
    // way.
    let denied = match principal {
        Principal::Grant(g) => g.spec.decide(op, target) == grants::Decision::Denied,
        Principal::Operator { .. } => {
            match principal::client_limit().filter(|_| principal.is_oauth_operator()) {
                Some(principal::ClientLimit::Rules(rules)) => {
                    rules.decide(op, target) == grants::Decision::Denied
                }
                _ => false,
            }
        }
    };
    if denied {
        "denied by deny rule"
    } else {
        "out of scope"
    }
}

/// The error code of an [`HlError`], for the audit reason of a concealed
/// failure.
fn code_of(e: &HlError) -> String {
    hlctrl_core::error::envelope(e)["error"]
        .as_str()
        .unwrap_or("error")
        .to_string()
}

// ---------------------------------------------------------------------------
// Deciding
// ---------------------------------------------------------------------------

impl HomelabServer {
    /// The single grant check: authorize `op` on every target `subject`
    /// resolves to. An operator always passes. A grant passes when, for each
    /// target, one of its rules lists `op` and covers it
    /// ([`grants::GrantSpec::allows`]); otherwise the call fails with the
    /// uniform [`HlError::ForbiddenByGrant`]. Every decision is noted for
    /// the call's audit row, with the resolved target.
    pub(crate) fn authorize<T: Subject>(
        &self,
        principal: &Principal,
        op: &'static str,
        mut subject: T,
    ) -> Result<Authorized<T>, HlError> {
        // A capture stopped at its settle point, or a replay whose digest
        // drifted, authorizes nothing more: no witness exists for an act
        // after it.
        if let Some(halt) = crate::approval::halted() {
            return Err(halt);
        }
        let targets = subject.targets();
        if let Some(out) = targets.iter().find(|t| !permits(principal, op, t)) {
            if let Principal::Grant(g) = principal {
                warn!(grant = %g.id, op, target = %out, "refused by grant");
            }
            let concerned = match subject.audit() {
                Some(mut v) => {
                    v["out_of_scope"] = json!(out);
                    v
                }
                None => json!(out),
            };
            return Err(self.refuse(op, concerned, refusal_reason(principal, op, out)));
        }
        let concerned = subject.audit().unwrap_or_else(|| match targets.as_slice() {
            [one] => json!(one),
            many => json!(many),
        });
        self.propose_gate(principal, op, &targets, &concerned)?;
        match subject.audit() {
            Some(v) => audit::note_allowed(op, v),
            None => {
                for t in &targets {
                    audit::note_allowed(op, json!(t));
                }
            }
        }
        crate::approval::capture_authorized(op, concerned);
        let caller = crate::role::caller_for(
            principal,
            &targets,
            &subject.containers(),
            &self.policy.current(),
        );
        subject.adopt_caller(&caller);
        Ok(Authorized {
            op,
            subject,
            caller,
        })
    }

    /// A grant's `approval: propose` ([`grants::GrantSpec::proposes_only`]),
    /// for `op` on `targets`, every one of them in its scope (none: a list
    /// tool's op). An ordinary call of a propose-only op is refused
    /// `propose_only`: the grant may only propose it (`homelab_propose`). A
    /// capture of the call records that it met one (the proposal tool
    /// refuses a step that met none), and the replay of an approved proposal
    /// is admitted. An operator is never held to it.
    pub(crate) fn propose_gate(
        &self,
        principal: &Principal,
        op: &str,
        targets: &[OpTarget],
        concerned: &Value,
    ) -> Result<(), HlError> {
        let Principal::Grant(g) = principal else {
            return Ok(());
        };
        let tool = crate::approval::current_tool();
        let tool = tool.as_deref();
        let proposes = if targets.is_empty() {
            g.spec.proposes_only(op, tool, None)
        } else {
            targets
                .iter()
                .any(|t| g.spec.proposes_only(op, tool, Some(t)))
        };
        if !proposes {
            return Ok(());
        }
        match crate::approval::proposal_mode() {
            crate::approval::ProposalMode::None => {
                audit::note_denied(
                    op,
                    concerned.clone(),
                    "propose_only: the grant may only propose the op".to_string(),
                );
                Err(HlError::ProposeOnly { op: op.to_string() })
            }
            crate::approval::ProposalMode::Capture(sink) => {
                sink.mark_proposed();
                Ok(())
            }
            // The owner approved this proposal; its digest is judged at the
            // call's first settle point.
            crate::approval::ProposalMode::Replay(_) => Ok(()),
        }
    }

    /// The uniform refusal: note the real reason and what the call named or
    /// resolved to, and answer `forbidden_by_grant` with nothing more.
    pub(crate) fn refuse(
        &self,
        op: &str,
        concerned: Value,
        why: impl std::fmt::Display,
    ) -> HlError {
        audit::note_denied(op, concerned, format!("forbidden_by_grant: {why}"));
        HlError::ForbiddenByGrant { op: op.to_string() }
    }

    /// A failure before authorization, as the caller may see it: for a
    /// grant, one that would tell whether something exists (not found,
    /// unknown node, ambiguous, denied by the path guard; but see
    /// [`Self::resolved`] for an ambiguity) is the uniform
    /// refusal; anything else, and everything for an operator, is returned
    /// as it is.
    pub(crate) fn conceal<T>(
        &self,
        principal: &Principal,
        op: &str,
        named: &Value,
        r: Result<T, HlError>,
    ) -> Result<T, HlError> {
        match principal {
            Principal::Grant(_) => self.conceal_from_grant(op, named, r),
            Principal::Operator { .. } => r,
        }
    }

    /// [`Self::conceal`] for a call known to be a grant's.
    fn conceal_from_grant<T>(
        &self,
        op: &str,
        named: &Value,
        r: Result<T, HlError>,
    ) -> Result<T, HlError> {
        match r {
            Err(
                e @ (HlError::NotFound { .. }
                | HlError::UnknownNode { .. }
                | HlError::Ambiguous { .. }
                | HlError::Denied { .. }),
            ) => Err(self.refuse(op, named.clone(), format!("{}: {e}", code_of(&e)))),
            r => r,
        }
    }

    /// The gate a list tool filters its items through. A grant none of whose
    /// rules lists `op` is refused outright.
    pub(crate) fn list_gate(
        &self,
        principal: &Principal,
        op: &'static str,
        named: Value,
    ) -> Result<ListGate, HlError> {
        if let Principal::Grant(g) = principal
            && !g.spec.has_op(op)
        {
            return Err(self.refuse(op, named, "no rule lists the op"));
        }
        self.propose_gate(principal, op, &[], &named)?;
        Ok(ListGate {
            principal: principal.clone(),
            op,
            shown: AtomicUsize::new(0),
            filtered: AtomicUsize::new(0),
            filtered_kinds: Mutex::new(BTreeSet::new()),
        })
    }

    /// The global scope, for `op`.
    pub(crate) fn global(
        &self,
        principal: &Principal,
        op: &'static str,
    ) -> Result<Authorized<Global>, HlError> {
        self.authorize(principal, op, Global)
    }

    /// Inventory node `node`, by the name the call gave: decided on the name
    /// alone, before anything is asked.
    pub(crate) fn node_target(
        &self,
        principal: &Principal,
        op: &'static str,
        node: &str,
    ) -> Result<Authorized<Node>, HlError> {
        self.authorize(principal, op, Node(node.to_string()))
    }

    // ---- services ----------------------------------------------------------

    /// Discover `service` (on `node`) the way `principal` may: a grant names
    /// a node one of its rules lists `op` on, or the call is refused before
    /// anything is asked; it is matched exactly and asked of those nodes
    /// only. Every match comes back: what a grant may act on is decided on
    /// all of them ([`Self::require_in_scope`]), never on a subset.
    async fn discover(
        &self,
        principal: &Principal,
        op: &'static str,
        service: &str,
        node: Option<&str>,
    ) -> Result<(Inventory, Vec<ServiceMatch>), HlError> {
        self.discover_with(principal, op, service, node, principal.name_match())
            .await
    }

    /// [`Self::discover`] matching the name as `mode` says, whoever calls.
    async fn discover_with(
        &self,
        principal: &Principal,
        op: &'static str,
        service: &str,
        node: Option<&str>,
        mode: NameMatch,
    ) -> Result<(Inventory, Vec<ServiceMatch>), HlError> {
        let (inv, mut matches) = self
            .discover_unrooted(principal, op, service, node, mode)
            .await?;
        self.fill_roots(principal, op, &inv, &mut matches, false)
            .await?;
        Ok((inv, matches))
    }

    /// [`Self::discover_with`] without asking any node for its project
    /// roots: each match keeps the root discovery itself reported (a
    /// container's is `None`). For a caller whose target carries its root
    /// from elsewhere (a file target, from the path its helper resolved).
    async fn discover_unrooted(
        &self,
        principal: &Principal,
        op: &'static str,
        service: &str,
        node: Option<&str>,
        mode: NameMatch,
    ) -> Result<(Inventory, Vec<ServiceMatch>), HlError> {
        let named = json!({"type": "service", "service": service, "node": node});
        let scope: Option<BTreeSet<String>> = match principal {
            Principal::Operator { .. } => None,
            Principal::Grant(g) => {
                let nodes: BTreeSet<String> = g
                    .spec
                    .nodes_for(op)
                    .into_iter()
                    .map(str::to_string)
                    .collect();
                if node.is_some_and(|n| !nodes.contains(n)) || nodes.is_empty() {
                    return Err(self.refuse(op, named, "no rule lists the op on that node"));
                }
                Some(nodes)
            }
        };
        let inv = self.load_inventory().await?;
        let found = discovery::which_scoped(
            self.runner.as_ref(),
            &inv,
            &self.cfg,
            service,
            node,
            mode,
            &|n| scope.as_ref().is_none_or(|s| s.contains(n)),
        )
        .await;
        let found = self.conceal(principal, op, &named, found)?;
        Ok((inv, found.matches))
    }

    /// The project roots `principal`'s root rules listing `op` need to
    /// decide a target on any of `nodes`: every project's root on each of
    /// them a root rule names ([`discovery::project_roots`]). Empty, and
    /// nothing asked, for an operator or a grant with no root rule listing
    /// `op` there; a node that is disabled or has no helper is never asked.
    ///
    /// On an action path (`listing` false) a failure to enumerate the roots
    /// decides the call ([`Self::fail_closed`]): a node that cannot be
    /// reached keeps its error, and any other failure refuses the call with
    /// the error's code in the audit row. A listing (`listing` true) warns
    /// and degrades instead: the node's projects have no known root, which
    /// no root rule covers, and the rest of the listing goes on.
    async fn root_index(
        &self,
        principal: &Principal,
        op: &str,
        inv: &Inventory,
        nodes: &BTreeSet<String>,
        listing: bool,
    ) -> Result<RootIndex, HlError> {
        let mut index = RootIndex::new();
        let Principal::Grant(g) = principal else {
            return Ok(index);
        };
        let wanted = g.spec.root_rule_nodes(op);
        for node in nodes {
            let node = node.as_str();
            let askable = inv.get(node).is_some_and(|e| e.enabled && e.has_helper());
            if !wanted.contains(node) || !askable {
                continue;
            }
            let found = discovery::project_roots(self.runner.as_ref(), inv, &self.cfg, node).await;
            let roots = match found {
                Ok(roots) => roots,
                Err(e) if listing => {
                    warn!(grant = %g.id, op, node, error = %e,
                          "project roots unknown; no root rule covers a project there");
                    Default::default()
                }
                Err(e) => self.fail_closed(op, json!({"type": "node", "node": node}), Err(e))?,
            };
            index.insert(node.to_string(), roots);
        }
        Ok(index)
    }

    /// Set the policy root of each of `matches` whose root is not yet known
    /// and that a root rule of `principal` listing `op` could decide
    /// ([`Self::root_index`], `listing` as there); every other match keeps
    /// `None`.
    async fn fill_roots(
        &self,
        principal: &Principal,
        op: &str,
        inv: &Inventory,
        matches: &mut [ServiceMatch],
        listing: bool,
    ) -> Result<(), HlError> {
        let nodes: BTreeSet<String> = matches
            .iter()
            .filter(|m| m.root.is_none())
            .map(|m| m.node.clone())
            .collect();
        let index = self.root_index(principal, op, inv, &nodes, listing).await?;
        for m in matches.iter_mut().filter(|m| m.root.is_none()) {
            m.root = index
                .get(&m.node)
                .and_then(|roots| roots.get(&m.project))
                .cloned();
        }
        Ok(())
    }

    /// A grant's call acts on the whole set its name denotes, never on a
    /// part of it: it is refused, uniformly, unless something matched and
    /// `in_scope` holds for every match. The audit row of a refusal names
    /// the matches out of scope (as `target_of` makes them), or what the
    /// call named when nothing matched. An operator always passes.
    fn require_in_scope(
        &self,
        principal: &Principal,
        op: &str,
        named: &Value,
        matches: &[ServiceMatch],
        in_scope: impl Fn(&ServiceMatch) -> bool,
        target_of: impl Fn(&ServiceMatch) -> OpTarget,
    ) -> Result<(), HlError> {
        if let Principal::Operator { .. } = principal {
            return Ok(());
        }
        if matches.is_empty() {
            return Err(self.refuse(op, named.clone(), "nothing matches"));
        }
        let mut out: Vec<OpTarget> = Vec::new();
        for t in matches.iter().filter(|m| !in_scope(m)).map(target_of) {
            if !out.contains(&t) {
                out.push(t);
            }
        }
        let why = if matches.iter().any(&in_scope) {
            "out of scope (some matches are in scope)"
        } else {
            "out of scope"
        };
        match out.as_slice() {
            [] => Ok(()),
            [one] => Err(self.refuse(op, json!(one), why)),
            many => Err(self.refuse(op, json!(many), why)),
        }
    }

    /// The operator's resolution of matches every one of which is in the
    /// grant's scope ([`Self::require_in_scope`]): its ambiguity names only
    /// in-scope candidates, so it reaches a grant as it reaches an operator;
    /// any other failure that would tell whether something exists is
    /// concealed as ever.
    fn resolved<T>(
        &self,
        principal: &Principal,
        op: &str,
        named: &Value,
        r: Result<T, HlError>,
    ) -> Result<T, HlError> {
        match r {
            Err(e @ HlError::Ambiguous { .. }) => Err(e),
            r => self.conceal(principal, op, named, r),
        }
    }

    /// This server's own identity when `m` is a match of its own compose
    /// project.
    fn own_project(&self, m: &ServiceMatch) -> Option<&crate::SelfIdentity> {
        self.self_identity.as_ref().filter(|id| id.matches(m))
    }

    /// Whether `m` is this server's own compose project.
    pub(crate) fn is_own_project(&self, m: &ServiceMatch) -> bool {
        self.own_project(m).is_some()
    }

    /// A grant's storage created inside one of its projects (a service's
    /// `data` entry kept as a dataset or subvolume): `dataset.create` on
    /// `name` (a dataset, or a subvolume's absolute path) of `node` must be
    /// covered by one of its rules, as for `homelab_dataset_create`. An
    /// operator is never refused here.
    pub(crate) fn grant_covers_storage_create(
        &self,
        principal: &Principal,
        node: &str,
        name: &str,
    ) -> Result<(), HlError> {
        const OP: &str = "dataset.create";
        let Principal::Grant(g) = principal else {
            return Ok(());
        };
        if g.spec.dataset_nodes(OP, Some(node), name).contains(node) {
            return Ok(());
        }
        Err(self.refuse(
            OP,
            json!({"type": "dataset", "dataset": name, "node": node}),
            "no rule covers the dataset name",
        ))
    }

    /// The `self_target` refusal of `service`, whose matches include this
    /// server's own project; `why` says what acting on it would do.
    fn self_target_error(&self, service: &str, why: &str) -> HlError {
        let (project, node) = self
            .self_identity
            .as_ref()
            .map_or(("", ""), |id| (id.project.as_str(), id.node.as_str()));
        HlError::SelfTarget {
            message: format!(
                "'{service}' resolves to this server's own compose project '{project}' on \
                 {node}: {why}"
            ),
        }
    }

    /// Refuse a grant's `service` (`self_target`) when any of its `matches`
    /// is this server's own compose project; an admin's call passes, to be
    /// asked about once resolved. Called before the matches are resolved:
    /// every match is checked, so an ambiguous result that includes this
    /// server's own project cannot be disambiguated into it. Compares the
    /// discovered compose project label, so a service-name alias is covered.
    /// `why` says what acting on it would do.
    fn refuse_grant_self_target(
        &self,
        principal: &Principal,
        service: &str,
        matches: &[ServiceMatch],
        why: &str,
    ) -> Result<(), HlError> {
        if matches!(principal, Principal::Grant(_))
            && matches.iter().any(|m| self.own_project(m).is_some())
        {
            return Err(self.self_target_error(service, why));
        }
        Ok(())
    }

    /// Guard a file tool's resolved `target` when it lies in this server's
    /// own compose project on its node, however it was addressed (the
    /// root-addressed form names no service, so the check is on the project
    /// the path resolved into). A mutating op (`file.edit`, `file.write`,
    /// `file.attrs`, `file.remove`, `file.rename`, `dir.create`,
    /// `dir.remove`, `dir.remove_tree`) there is refused for a grant (`self_target`) and asks an
    /// admin's approval (trigger `self_target`): the project's compose file,
    /// `.env` and `secrets/` decide what this server runs with. A read
    /// (`file.read`, `file.list`) is refused, for every caller, only inside
    /// the project's `secrets/`, which hold this server's credentials (the
    /// path guard refuses reading any project's `secrets/` too). A mutation
    /// of a root-addressed path on this server's own node, whose enclosing
    /// project the node could not say (`ResolvedFile::project_unknown`), is
    /// refused for every caller, with the helper's `unavailable` error: the
    /// project cannot be ruled out as this server's own, and an approval
    /// could not say what it approves. So is one in a directory that several
    /// projects claim equally when this server's own project is one of them
    /// (`ResolvedFile::project_claimants`), with `self_target`.
    pub(crate) async fn self_file_gate(
        &self,
        principal: &Principal,
        op: &str,
        target: &ResolvedFile,
    ) -> Result<(), HlError> {
        let Some(id) = &self.self_identity else {
            return Ok(());
        };
        let reads = matches!(op, "file.read" | "file.list");
        // On this server's own node, a mutation of a root-addressed path whose
        // enclosing project the node could not say cannot be ruled out as
        // inside this server's own project: refused with the helper's own
        // answer, which is `unavailable` and so worth retrying once the node
        // can discover its projects again.
        if target.node == id.node
            && !reads
            && target.project.is_none()
            && let Some(why) = &target.project_unknown
        {
            let mut error = why.clone();
            error.message = format!(
                "cannot tell whether {} lies in this server's own compose project '{}' on {}, \
                 so it is not changed: the node could not discover its compose projects \
                 ({}). Retry once it can, or change the file on the node directly",
                target.path, id.project, id.node, why.message
            );
            return Err(HlError::Helper {
                node: target.node.clone(),
                error: Box::new(error),
            });
        }
        // Likewise when several projects claim the path's directory equally
        // and one of them is this server's own: which project encloses the
        // path is not known, so it cannot be ruled out.
        if target.node == id.node
            && !reads
            && target
                .project_claimants
                .iter()
                .any(|p| p.as_str() == id.project)
        {
            return Err(HlError::SelfTarget {
                message: format!(
                    "{} lies in a directory that several compose projects claim ({}), one of \
                     them this server's own '{}' on {}, so it cannot be ruled out as part of it: \
                     its files decide what this server runs with. Change them on the node \
                     directly",
                    target.path,
                    target
                        .project_claimants
                        .iter()
                        .map(|p| p.as_str())
                        .collect::<Vec<_>>()
                        .join(", "),
                    id.project,
                    id.node
                ),
            });
        }
        let ours = target.node == id.node
            && target
                .project
                .as_ref()
                .is_some_and(|p| p.as_str() == id.project);
        if !ours {
            return Ok(());
        }
        if reads {
            let secrets = format!("{}/secrets", target.service_dir.trim_end_matches('/'));
            if target.path == secrets || target.path.starts_with(&format!("{secrets}/")) {
                return Err(HlError::SelfTarget {
                    message: format!(
                        "{} is in the secrets/ of this server's own compose project '{}' on \
                         {}: they are this server's own credentials, which no tool reads out",
                        target.path, id.project, id.node
                    ),
                });
            }
            return Ok(());
        }
        if matches!(principal, Principal::Grant(_)) {
            return Err(HlError::SelfTarget {
                message: format!(
                    "{} is in this server's own compose project '{}' on {}: its files decide \
                     what this server runs with and its secrets are this server's own \
                     credentials. A grant cannot change them",
                    target.path, id.project, id.node
                ),
            });
        }
        let what = format!(
            "{op} of {} changes the files that decide what this server runs with",
            target.path
        );
        self.approve_self_target(
            principal,
            op,
            json!({"node": target.node, "project": id.project, "path": target.path}),
            what,
        )
        .await
    }

    /// Resolve `service` to one compose project location and authorize `op`
    /// on it: every match must be in a project a rule listing `op` covers.
    pub(crate) async fn project_target(
        &self,
        principal: &Principal,
        op: &'static str,
        service: &str,
        node: Option<&str>,
    ) -> Result<(Inventory, Authorized<Project>), HlError> {
        self.project_target_guarded(principal, op, service, node, None)
            .await
    }

    /// As [`Self::project_target`], for a secret write (`secret.generate`,
    /// either side of `secret.copy`, `secret.set`): a match that is this
    /// server's own project refuses a grant's call (`self_target`) before
    /// resolving, and an admin's call resolved to it asks for approval
    /// (trigger `self_target`). Its `secrets/` hold this server's
    /// credentials (the file tools are guarded by [`Self::self_file_gate`]).
    pub(crate) async fn secret_project_target(
        &self,
        principal: &Principal,
        op: &'static str,
        service: &str,
        node: Option<&str>,
    ) -> Result<(Inventory, Authorized<Project>), HlError> {
        self.project_target_guarded(
            principal,
            op,
            service,
            node,
            Some("its secrets are this server's own credentials, which a grant cannot write"),
        )
        .await
    }

    /// The compose project labelled exactly `project` on `node`, authorized
    /// for `op`; `Ok(None)` when none of that label exists there. Where
    /// [`Self::project_target`] resolves a locator that may be a project,
    /// service, container or image name, this takes the project label only,
    /// so another project's service of the same name neither makes it
    /// ambiguous nor stands in for it.
    ///
    /// Authorization comes first as far as the rules can decide it by name:
    /// a restricted principal whose rules list `op` on no such node is
    /// refused before the inventory is read or the node asked
    /// ([`Self::require_node_listed`]); the resolved project is then
    /// authorized as for every project tool. A node that cannot be asked is
    /// its error, never `None` ([`discovery::locate_project_exact`]). Asks
    /// nobody.
    pub(crate) async fn exact_project_target(
        &self,
        principal: &Principal,
        op: &'static str,
        project: &str,
        node: &str,
    ) -> Result<Option<Authorized<Project>>, HlError> {
        let named = json!({"type": "project", "project": project, "node": node});
        self.require_node_listed(principal, op, node)?;
        let inv = self.load_inventory().await?;
        let found =
            discovery::locate_project_exact(self.runner.as_ref(), &inv, &self.cfg, project, node)
                .await;
        let Some(mut m) = self.conceal(principal, op, &named, found)? else {
            return Ok(None);
        };
        self.fill_roots(principal, op, &inv, std::slice::from_mut(&mut m), false)
            .await?;
        Ok(Some(self.authorize(principal, op, Project(m))?))
    }

    /// Refuse, from the rules alone and before anything is asked, a call on
    /// `node` that a restricted principal's rules cannot cover: a grant, or
    /// an OAuth operator limited by a `principals` entry
    /// ([`principal::client_limit`]; one no longer listed is covered by
    /// nothing), none of whose rules lists `op` on `node`. Every other
    /// operator passes.
    fn require_node_listed(
        &self,
        principal: &Principal,
        op: &'static str,
        node: &str,
    ) -> Result<(), HlError> {
        let listed = match principal {
            Principal::Grant(g) => g.spec.nodes_for(op).contains(node),
            Principal::Operator { .. } if principal.is_oauth_operator() => {
                match principal::client_limit() {
                    Some(principal::ClientLimit::Rules(spec)) => spec.nodes_for(op).contains(node),
                    Some(principal::ClientLimit::Nothing) => false,
                    None => true,
                }
            }
            Principal::Operator { .. } => true,
        };
        if listed {
            return Ok(());
        }
        Err(self.refuse(
            op,
            json!({"type": "node", "node": node}),
            "no rule lists the op on that node",
        ))
    }

    /// Its `self_target` approval is asked when it ends, beside the tool's
    /// `always` reason, unless the caller gathers itself.
    async fn project_target_guarded(
        &self,
        principal: &Principal,
        op: &'static str,
        service: &str,
        node: Option<&str>,
        refuse_self: Option<&str>,
    ) -> Result<(Inventory, Authorized<Project>), HlError> {
        self.gathered(
            principal,
            self.project_target_gathering(principal, op, service, node, refuse_self),
        )
        .await
    }

    async fn project_target_gathering(
        &self,
        principal: &Principal,
        op: &'static str,
        service: &str,
        node: Option<&str>,
        refuse_self: Option<&str>,
    ) -> Result<(Inventory, Authorized<Project>), HlError> {
        let named = json!({"type": "service", "service": service, "node": node});
        let (inv, matches) = self.discover(principal, op, service, node).await?;
        self.require_in_scope(
            principal,
            op,
            &named,
            &matches,
            |m| permits(principal, op, &project_of(m)),
            project_of,
        )?;
        if let Some(why) = refuse_self {
            self.refuse_grant_self_target(principal, service, &matches, why)?;
        }
        let m = self.resolved(
            principal,
            op,
            &named,
            discovery::resolve_target(matches, node),
        )?;
        if refuse_self.is_some()
            && let Some(id) = self.own_project(&m)
        {
            let what = format!(
                "{op} writes the secrets/ of '{}' on {}, which hold this server's own \
                 credentials",
                id.project, id.node
            );
            self.approve_self_target(
                principal,
                op,
                json!({"node": m.node, "project": m.project}),
                what,
            )
            .await?;
        }
        Ok((inv, self.authorize(principal, op, Project(m))?))
    }

    /// Resolve `service` to the one container `op` acts on (its logs) and
    /// authorize it. Every container the name matches must be covered, so a
    /// project's name reaches a grant only when it covers every container
    /// of the project; it then resolves as for an operator.
    pub(crate) async fn container_target(
        &self,
        principal: &Principal,
        op: &'static str,
        service: &str,
        node: Option<&str>,
    ) -> Result<(Inventory, Authorized<Container>), HlError> {
        let named = json!({"type": "service", "service": service, "node": node});
        let (inv, matches) = self.discover(principal, op, service, node).await?;
        self.require_in_scope(
            principal,
            op,
            &named,
            &matches,
            |m| permits(principal, op, &container_of(m)),
            container_of,
        )?;
        let m = self.resolved(
            principal,
            op,
            &named,
            discovery::resolve_container(matches, node, service),
        )?;
        Ok((inv, self.authorize(principal, op, Container(m))?))
    }

    /// The k3s container `service` means for a read, authorized; none when
    /// the read is Docker's ([`kube::read_target`]). A caller without a k3s
    /// scope is never told whether k3s holds the name: its call goes to
    /// Docker, or is refused when it asks for k3s outright. A grant's name is
    /// looked for in its namespaces first, and not in Docker beside them: an
    /// ambiguity would tell it of a container outside its rules.
    pub(crate) async fn pod_target(
        &self,
        principal: &Principal,
        op: &'static str,
        service: &str,
        node: Option<&str>,
        engine: Option<kube::Engine>,
    ) -> Result<PodTarget, HlError> {
        let scope = crate::k3s::scope(principal, op);
        let asked = engine == Some(kube::Engine::Kubernetes);
        if scope.is_empty() {
            if asked {
                let named = json!({"type": "service", "service": service, "node": node});
                return Err(self.refuse(op, named, "no rule covers a k3s pod"));
            }
            return Ok(PodTarget::default());
        }
        let inv = self.load_inventory().await?;
        let (engine, or_docker) = match &scope {
            kube::Scope::Tenant(_) if engine.is_none() && !service.contains('/') => {
                if !inv.helper_nodes().any(|(n, e)| {
                    e.kubernetes && node.is_none_or(|w| w == n) && scope.role(n).is_some()
                }) {
                    return Ok(PodTarget::default());
                }
                (Some(kube::Engine::Kubernetes), true)
            }
            _ => (engine, false),
        };
        let runner = self.runner.as_ref();
        let found =
            match kube::read_target(runner, &inv, &self.cfg, &scope, service, node, engine).await {
                Err(HlError::NotFound { .. }) if or_docker => return Ok(PodTarget::default()),
                // A k3s that cannot be asked takes nothing from what the
                // grant may do in Docker. An answer that holds, holds.
                Err(
                    e @ (HlError::Helper { .. }
                    | HlError::Unreachable { .. }
                    | HlError::NodePolicy { .. }),
                ) if or_docker => {
                    return Ok(PodTarget {
                        pod: None,
                        notes: vec![format!(
                            "k3s could not be asked for {service}: {}",
                            hlctrl_core::error::error_chain(&e)
                        )],
                    });
                }
                other => other?,
            };
        Ok(PodTarget {
            pod: found
                .pod
                .map(|k| Ok::<_, HlError>((inv, self.authorize(principal, op, Pod(k))?)))
                .transpose()?,
            notes: found.notes,
        })
    }

    /// Read the log of the authorized k3s container, from its node or Loki.
    pub(crate) async fn read_pod_logs(
        &self,
        inv: &Inventory,
        auth: Authorized<Pod>,
        plan: &ContainerLogs,
        loki: Option<&GatedLoki>,
    ) -> Result<hlctrl_core::types::LogsResult, HlError> {
        auth.require(LOGS_OP)?;
        let loki = loki.map(|l| l.pod(&auth)).transpose()?;
        let runner = self.runner.as_ref();
        let scope = of_pod(auth.caller(), &auth.subject.0);
        kube::logs_of(runner, inv, &self.cfg, &scope, loki, &auth.subject.0, plan).await
    }

    pub(crate) async fn inspect_pod(
        &self,
        inv: &Inventory,
        auth: Authorized<Pod>,
    ) -> Result<kube::KubeInspectResult, HlError> {
        auth.require("container.inspect")?;
        let scope = of_pod(auth.caller(), &auth.subject.0);
        kube::inspect_of(
            self.runner.as_ref(),
            inv,
            &self.cfg,
            &scope,
            &auth.subject.0,
        )
        .await
    }

    /// Resolve `service` to the one running container a `docker exec` runs
    /// in, and authorize it. The name is matched exactly for every principal
    /// (never a substring, an operator's included) and resolved over every
    /// match on the grant's nodes ([`discovery::resolve_exec_container`]):
    /// to one service, then to that service's running container.
    ///
    /// For a grant, only the container the name resolves to must be in
    /// scope, so a container the resolution passes over (a stopped replica
    /// of the service, a project sibling the query did not name) never
    /// refuses the call. A resolved container out of scope is refused. A
    /// failed resolution reaches a grant as the uniform refusal, except an
    /// ambiguity every candidate of which is in scope, which is returned as
    /// it is: an ambiguity never names a container outside the grant's
    /// scope.
    pub(crate) async fn exec_target(
        &self,
        principal: &Principal,
        op: &'static str,
        service: &str,
        node: Option<&str>,
    ) -> Result<(Inventory, Authorized<Container>), HlError> {
        let named = json!({"type": "service", "service": service, "node": node});
        let (inv, matches) = self
            .discover_with(principal, op, service, node, NameMatch::Exact)
            .await?;
        let in_scope = |m: &ServiceMatch| permits(principal, op, &container_of(m));
        let m = match discovery::resolve_exec_container(matches.clone(), node, service) {
            Ok(m) => {
                let one = std::slice::from_ref(&m);
                self.require_in_scope(principal, op, &named, one, in_scope, container_of)?;
                m
            }
            Err(HlError::Ambiguous {
                message,
                candidates,
            }) => {
                // The matches the ambiguity names (a container name is
                // unique on its node).
                let named_by = |m: &&ServiceMatch| {
                    candidates.iter().any(|c| {
                        c["node"] == m.node.as_str() && c["container"] == m.container.as_str()
                    })
                };
                let listed: Vec<ServiceMatch> = matches.iter().filter(named_by).cloned().collect();
                self.require_in_scope(principal, op, &named, &listed, in_scope, container_of)?;
                return Err(HlError::Ambiguous {
                    message,
                    candidates,
                });
            }
            Err(e) => return self.conceal(principal, op, &named, Err(e)),
        };
        Ok((inv, self.authorize(principal, op, Container(m))?))
    }

    /// Resolve `service` to the compose project a one-shot command runs in
    /// (`compose.oneshot`), and authorize it. The name is matched exactly
    /// for every principal (never a substring, an operator's included), as
    /// for `docker.exec`; a project with no container is found through its
    /// helper's enumeration. Every match must be in a project a project or
    /// root rule listing `op` covers: a container rule never does, since the
    /// run creates a container no rule names. A match that is this server's
    /// own project refuses a grant's call (`self_target`) before resolving:
    /// a container of it runs with this server's credentials and secrets.
    /// An admin's run there asks for approval (`approve_oneshot`).
    pub(crate) async fn oneshot_target(
        &self,
        principal: &Principal,
        op: &'static str,
        service: &str,
        node: Option<&str>,
    ) -> Result<(Inventory, Authorized<Project>), HlError> {
        let named = json!({"type": "service", "service": service, "node": node});
        let (inv, matches) = self
            .discover_with(principal, op, service, node, NameMatch::Exact)
            .await?;
        if matches.is_empty() && matches!(principal, Principal::Operator { .. }) {
            return Err(HlError::NotFound {
                data: Default::default(),
                message: format!("service '{service}' not found on any node"),
            });
        }
        self.require_in_scope(
            principal,
            op,
            &named,
            &matches,
            |m| permits(principal, op, &project_of(m)),
            project_of,
        )?;
        self.refuse_grant_self_target(
            principal,
            service,
            &matches,
            "a container of it runs with this server's credentials and secrets",
        )?;
        let m = self.resolved(
            principal,
            op,
            &named,
            discovery::resolve_target(matches, node),
        )?;
        Ok((inv, self.authorize(principal, op, Project(m))?))
    }

    /// Resolve `service` to one compose project location for a compose
    /// call of `op` on `services` of it (none: the whole project), and
    /// authorize it:
    ///
    /// - a project rule, a root rule naming the project's policy root or a
    ///   node rule listing `op` covers the project: the whole project, or
    ///   any of its services;
    /// - otherwise, for a lifecycle op ([`crate::ops::container_scopable`])
    ///   naming services, container rules listing `op` must cover every
    ///   container of every named service and, for `up`/`start`, of every
    ///   service they depend on ([`Self::compose_containers`]);
    /// - nothing else: the whole project needs a project, root or node rule.
    ///
    /// The name itself must denote only what the grant may reach: every
    /// match is a container of a project a project, root or node rule
    /// covers, a container
    /// a container rule covers, or (when the name is the project's own) a
    /// container of a project holding a covered container.
    ///
    /// A match that is this server's own project refuses a grant's call
    /// (`self_target`). For an admin, [`Self::self_compose_gate`] decides
    /// once the project resolved to it: a lifecycle verb touching the
    /// server's own service is refused, anything else asks for approval.
    ///
    /// Its `self_target` approval is asked when it ends, beside the tool's
    /// `always` reason, unless the caller gathers itself (`homelab_compose`
    /// asks it with its dry run's items).
    pub(crate) async fn compose_target(
        &self,
        principal: &Principal,
        op: &'static str,
        service: &str,
        node: Option<&str>,
        services: &[String],
    ) -> Result<(Inventory, Authorized<Compose>), HlError> {
        self.gathered(
            principal,
            self.compose_target_gathering(principal, op, service, node, services),
        )
        .await
    }

    async fn compose_target_gathering(
        &self,
        principal: &Principal,
        op: &'static str,
        service: &str,
        node: Option<&str>,
        services: &[String],
    ) -> Result<(Inventory, Authorized<Compose>), HlError> {
        let named = json!({"type": "service", "service": service, "node": node,
                           "services": services});
        let (inv, matches) = self.discover(principal, op, service, node).await?;
        if matches.is_empty() && matches!(principal, Principal::Operator { .. }) {
            return Err(HlError::NotFound {
                data: Default::default(),
                message: format!("service '{service}' not found on any node"),
            });
        }
        let by_container = crate::ops::container_scopable(op) && !services.is_empty();
        let covered = |m: &ServiceMatch| permits(principal, op, &container_of(m));
        self.require_in_scope(
            principal,
            op,
            &named,
            &matches,
            |m| {
                permits(principal, op, &project_of(m))
                    || (by_container
                        && (covered(m)
                            || (m.project == service
                                && matches.iter().any(|x| {
                                    x.node == m.node && x.project == m.project && covered(x)
                                }))))
            },
            project_of,
        )?;
        self.refuse_grant_self_target(principal, service, &matches, SELF_LIFECYCLE_WHY)?;
        let m = self.resolved(
            principal,
            op,
            &named,
            discovery::resolve_target(matches, node),
        )?;
        self.self_compose_gate(principal, op, &inv, &m, service, services)
            .await?;
        self.self_network_gate(op, &inv, &m).await?;
        let scope = if permits(principal, op, &project_of(&m)) {
            ComposeScope::Project
        } else if by_container {
            self.compose_containers(op, &inv, principal.caller_role(), &m, services)
                .await?
        } else {
            return Err(self.refuse(
                op,
                json!(project_of(&m)),
                "out of scope (the whole project needs a project, root or node rule)",
            ));
        };
        let subject = Compose {
            project: m,
            services: services.to_vec(),
            scope,
        };
        Ok((inv, self.authorize(principal, op, subject)?))
    }

    /// An admin's compose call of `op` on `services` (none: the whole
    /// project) of `m`, when `m` is this server's own project:
    ///
    /// - `pull` asks for approval (trigger `self_target`);
    /// - every other verb is a lifecycle verb (`down` and `rmi` act on the
    ///   whole project). One that would stop or recreate the server's own
    ///   service (`HLCTRL_MCP_SELF_SERVICE`) is refused, as is every one
    ///   while that service is not configured: the server would be killed
    ///   mid-call, and the helper kills compose half-way when the server's
    ///   channel drops. What a verb touches is the named services and, for
    ///   `up`, `start` and `rebuild`, every service they depend on;
    /// - a lifecycle verb on other services of the project asks for
    ///   approval.
    async fn self_compose_gate(
        &self,
        principal: &Principal,
        op: &'static str,
        inv: &Inventory,
        m: &ServiceMatch,
        service: &str,
        services: &[String],
    ) -> Result<(), HlError> {
        let Some(id) = self.own_project(m) else {
            return Ok(());
        };
        let target = json!({"node": m.node, "project": m.project, "services": services});
        if op == "compose.pull" {
            let what = format!(
                "{op} of '{}' on {} pulls new images for this server's own project",
                id.project, id.node
            );
            return self.approve_self_target(principal, op, target, what).await;
        }
        let Some(own) = id.service.as_deref() else {
            return Err(self.self_target_error(
                service,
                &format!(
                    "{SELF_LIFECYCLE_WHY} (HLCTRL_MCP_SELF_SERVICE is not set, so every \
                     service of the project counts as the server's own)"
                ),
            ));
        };
        if services.is_empty() {
            return Err(self.self_target_error(
                service,
                &format!(
                    "{op} on the whole project touches the server's own service '{own}': \
                     {SELF_LIFECYCLE_WHY}. Name the other services in `services` to act on them"
                ),
            ));
        }
        let touched: BTreeSet<String> =
            if matches!(op, "compose.up" | "compose.start" | "compose.rebuild") {
                compose_read::service_graph_matched(
                    self.runner.as_ref(),
                    inv,
                    &self.cfg,
                    principal.caller_role(),
                    m.clone(),
                )
                .await
                .and_then(|g| g.closure(services.iter().map(String::as_str)))
                .map_err(|e| {
                    self.self_target_error(
                        service,
                        &format!(
                            "which services {op} would touch is not known ({}: {e}), so it \
                             cannot be ruled out that it touches the server's own service \
                             '{own}': {SELF_LIFECYCLE_WHY}",
                            code_of(&e)
                        ),
                    )
                })?
            } else {
                services.iter().cloned().collect()
            };
        if touched.contains(own) {
            return Err(self.self_target_error(
                service,
                &format!("{op} touches the server's own service '{own}': {SELF_LIFECYCLE_WHY}"),
            ));
        }
        let what = format!(
            "{op} of {} in '{}' on {}, beside this server's own service '{own}'",
            touched.into_iter().collect::<Vec<_>>().join(", "),
            id.project,
            id.node
        );
        self.approve_self_target(principal, op, target, what).await
    }

    /// Refuse, for every caller, a compose `op` on project `m` that would
    /// remove or recreate a docker network this server's own container is
    /// attached to (`self_network`, [`hlctrl_core::self_network`]): `down`
    /// or `rmi` of a project declaring one non-external, `up` or `rebuild`
    /// whose rendered definition of one differs from the live network. Only
    /// on this server's own node, and only with the self variables set;
    /// any other op passes. When the server's networks or the project's
    /// cannot be read, it is refused too (`reason: unknown`): it cannot be
    /// ruled out.
    pub(crate) async fn self_network_gate(
        &self,
        op: &'static str,
        inv: &Inventory,
        m: &ServiceMatch,
    ) -> Result<(), HlError> {
        use hlctrl_core::self_network::{self, Effect};
        let Some(id) = &self.self_identity else {
            return Ok(());
        };
        let Some(effect) = Effect::of_op(op) else {
            return Ok(());
        };
        if m.node != id.node {
            return Ok(());
        }
        let refuse = |reason: &str, networks: Vec<String>, what: String| {
            let mut data = hlctrl_core::error::ErrorData::new();
            data.insert("node".into(), json!(m.node));
            data.insert("project".into(), json!(m.project));
            data.insert("op".into(), json!(op));
            data.insert("reason".into(), json!(reason));
            data.insert("networks".into(), json!(networks));
            HlError::SelfNetwork {
                message: format!(
                    "{op} of '{}' on {}: {what}. This server reaches {} through those \
                     networks, so the operation would cut it off mid-run. Do it over ssh on \
                     the node, or with `hlctrl compose` from a workstation; if this server's \
                     address on the network moves, update the hlctrl key's `from=` pins first",
                    m.project, m.node, m.node
                ),
                data,
            }
        };
        let unknown = |what: &str, e: HlError| {
            refuse(
                "unknown",
                Vec::new(),
                format!(
                    "{what} could not be read ({}: {e}), so it cannot be ruled out that it \
                     removes or recreates a network this server is attached to",
                    code_of(&e)
                ),
            )
        };
        let own = self_network::own_networks(
            self.runner.as_ref(),
            inv,
            &self.cfg,
            &id.node,
            &id.project,
            id.service.as_deref(),
        )
        .await
        .map_err(|e| unknown("this server's own networks", e))?;
        let report = self_network::project_networks(
            self.runner.as_ref(),
            inv,
            &self.cfg,
            &m.node,
            &m.project,
        )
        .await
        .map_err(|e| unknown("the project's networks", e))?;
        let hits = self_network::collisions(effect, &m.project, &own, &report);
        if hits.is_empty() {
            return Ok(());
        }
        let what = hits
            .iter()
            .map(|c| match c.effect {
                Effect::Removes => format!("it removes network {}", c.network),
                Effect::Recreates => format!(
                    "it recreates network {} (its {} differ from the live network)",
                    c.network,
                    c.differs.join(", ")
                ),
            })
            .collect::<Vec<_>>()
            .join("; ");
        let reason = match effect {
            Effect::Removes => "removes",
            Effect::Recreates => "recreates",
        };
        Err(refuse(
            reason,
            hits.into_iter().map(|c| c.network).collect(),
            what,
        ))
    }

    /// The containers a compose call of `op` on `services` of project `m`
    /// acts on: those of each named service and, for `up`, `start` and
    /// `rebuild` (which bring a service's dependencies up with it), of every service
    /// they depend on, transitively, as the project's compose file declares
    /// ([`compose_read::ServiceGraph`]). A service with no container, or a
    /// dependency graph that cannot be read, refuses the call: what it would
    /// act on is not known, so it is not authorized.
    async fn compose_containers(
        &self,
        op: &'static str,
        inv: &Inventory,
        caller: CallerRole,
        m: &ServiceMatch,
        services: &[String],
    ) -> Result<ComposeScope, HlError> {
        let concerned = || {
            json!({"type": "project", "node": m.node, "project": m.project,
                                  "services": services})
        };
        let runner = self.runner.as_ref();
        let acting: BTreeSet<String> =
            if matches!(op, "compose.up" | "compose.start" | "compose.rebuild") {
                let graph =
                    compose_read::service_graph_matched(runner, inv, &self.cfg, caller, m.clone())
                        .await
                        .and_then(|g| g.closure(services.iter().map(String::as_str)));
                self.fail_closed(op, concerned(), graph)?
            } else {
                services.iter().cloned().collect()
            };
        let all = discovery::project_containers(runner, inv, &self.cfg, &m.node, &m.project).await;
        let mut all = self.fail_closed(op, concerned(), all)?;
        // Every container of the project is in the project's root.
        for c in &mut all {
            c.root.clone_from(&m.root);
        }
        let mut containers = Vec::new();
        for svc in &acting {
            let of: Vec<ServiceMatch> = all.iter().filter(|c| &c.service == svc).cloned().collect();
            if of.is_empty() {
                return Err(self.refuse(
                    op,
                    concerned(),
                    format!("service {svc} has no container to authorize"),
                ));
            }
            containers.extend(of);
        }
        let dependencies = acting
            .into_iter()
            .filter(|s| !services.contains(s))
            .collect();
        Ok(ComposeScope::Containers {
            dependencies,
            containers,
        })
    }

    /// A step a grant's authorization depends on: a node that could not be
    /// reached keeps its error; any other failure refuses the call, since
    /// what it would act on is not known.
    fn fail_closed<T>(
        &self,
        op: &str,
        concerned: Value,
        r: Result<T, HlError>,
    ) -> Result<T, HlError> {
        match r {
            Ok(v) => Ok(v),
            Err(e @ (HlError::Unreachable { .. } | HlError::Busy { .. })) => Err(e),
            Err(e) => Err(self.refuse(op, concerned, format!("{}: {e}", code_of(&e)))),
        }
    }

    /// Resolve `selector` at `address` for the path guard's `guard_op`,
    /// then authorize `op` on the resolved path and apply the
    /// `require_reason` policy of the resolved project (the default one for
    /// a path in no project). Every match of a grant's call must first be in
    /// a project whose paths one of its rules could cover, and a
    /// root-addressed call must name a root one of its rules could cover
    /// paths in, so nothing outside the grant is resolved. Nothing on the
    /// node has changed when this returns.
    pub(crate) async fn file_target(
        &self,
        principal: &Principal,
        op: &'static str,
        address: &FileAddress,
        selector: &FileSelector,
        guard_op: Operation,
        reason: Option<&str>,
    ) -> Result<(Inventory, Authorized<ResolvedFile>), HlError> {
        let (inv, mut resolved) = self
            .file_targets(
                principal,
                op,
                address,
                std::slice::from_ref(selector),
                guard_op,
                reason,
            )
            .await?;
        let auth = resolved.pop().expect("one target per selector");
        Ok((inv, auth))
    }

    /// [`Self::file_target`] for several paths at one address: a service is
    /// discovered and resolved to a project once, and every selector is
    /// resolved under that one match (or under the one root) and authorized
    /// for `op` on its own (an audit note each); the `require_reason` policy
    /// of the first target's project is then applied once. Any refusal
    /// refuses the whole call. The targets come back in the order of
    /// `selectors`.
    ///
    /// Its approvals (a `self_target` per path, `write_unlisted_path` for the
    /// admin's mutations of paths no `fs.allow_paths` entry covers) are
    /// gathered and asked once when it ends, beside the tool's `always`
    /// reason ([`Self::gathered`]); a caller gathering itself
    /// ([`crate::approval::deferring`]) asks them where it settles.
    pub(crate) async fn file_targets(
        &self,
        principal: &Principal,
        op: &'static str,
        address: &FileAddress,
        selectors: &[FileSelector],
        guard_op: Operation,
        reason: Option<&str>,
    ) -> Result<(Inventory, Vec<Authorized<ResolvedFile>>), HlError> {
        self.gathered(
            principal,
            self.file_targets_gathering(principal, op, address, selectors, guard_op, reason),
        )
        .await
    }

    async fn file_targets_gathering(
        &self,
        principal: &Principal,
        op: &'static str,
        address: &FileAddress,
        selectors: &[FileSelector],
        guard_op: Operation,
        reason: Option<&str>,
    ) -> Result<(Inventory, Vec<Authorized<ResolvedFile>>), HlError> {
        let (inv, targets) = self
            .resolve_file_targets(principal, op, address, selectors, guard_op, reason)
            .await?;
        // An admin's mutation of a path no `fs.allow_paths` entry covers
        // (outside every root, or in a root the entries leave out) asks
        // `write_unlisted_path`, once for every such path of the call.
        let unlisted: Vec<String> = targets
            .iter()
            .filter(|t| t.unlisted())
            .map(|t| t.path.clone())
            .collect();
        if guard_op.is_mutating()
            && let Some(first) = targets.first()
            && !unlisted.is_empty()
        {
            self.approve_write_unlisted_path(principal, op, &first.node, unlisted)
                .await?;
        }
        Ok((inv, targets))
    }

    /// The resolution and authorization of [`Self::file_targets_gathering`],
    /// by the form of `address`.
    async fn resolve_file_targets(
        &self,
        principal: &Principal,
        op: &'static str,
        address: &FileAddress,
        selectors: &[FileSelector],
        guard_op: Operation,
        reason: Option<&str>,
    ) -> Result<(Inventory, Vec<Authorized<ResolvedFile>>), HlError> {
        let selector = match selectors {
            [one] => format!("{one:?}"),
            many => format!("{many:?}"),
        };
        let (service, node) = match address {
            FileAddress::Service { service, node } => (service.as_str(), node.as_deref()),
            FileAddress::Root { node, root } => {
                return self
                    .root_file_targets(principal, op, node, root, selectors, guard_op, reason)
                    .await;
            }
            FileAddress::Absolute { node } => {
                return self
                    .abs_file_targets(principal, op, node, selectors, guard_op, reason)
                    .await;
            }
        };
        let named = json!({"type": "service", "service": service, "node": node,
                           "selector": selector});
        let (inv, matches) = self
            .discover_unrooted(principal, op, service, node, principal.name_match())
            .await?;
        self.require_in_scope(
            principal,
            op,
            &named,
            &matches,
            |m| match principal {
                Principal::Operator { .. } => true,
                Principal::Grant(g) => g.spec.may_reach_project_paths(op, &m.node, &m.project),
            },
            project_of,
        )?;
        let matched = self.resolved(
            principal,
            op,
            &named,
            discovery::resolve_target(matches, node),
        )?;
        let mut targets = Vec::with_capacity(selectors.len());
        for selector in selectors {
            let resolved = resolve_file_matched(
                self.runner.as_ref(),
                &inv,
                &self.cfg,
                principal.caller_role(),
                matched.clone(),
                selector,
                guard_op,
            )
            .await;
            let resolved = self.conceal(principal, op, &named, resolved)?;
            let auth = self.authorize(principal, op, resolved)?;
            self.self_file_gate(principal, op, &auth.subject).await?;
            targets.push(auth);
        }
        if let Some(first) = targets.first() {
            self.enforce_policy(op, first.project.as_ref().map(|p| p.as_str()), reason)?;
        }
        Ok((inv, targets))
    }

    /// [`Self::file_targets`] for a path relative to policy root `root` of
    /// `node`. A grant's call is refused before anything is resolved unless
    /// one of its rules listing `op` could cover a path there
    /// ([`crate::grants::GrantSpec::may_reach_root_paths`]); each resolved
    /// path is then authorized like any other.
    #[allow(clippy::too_many_arguments)]
    async fn root_file_targets(
        &self,
        principal: &Principal,
        op: &'static str,
        node: &str,
        root: &RootName,
        selectors: &[FileSelector],
        guard_op: Operation,
        reason: Option<&str>,
    ) -> Result<(Inventory, Vec<Authorized<ResolvedFile>>), HlError> {
        let selector = match selectors {
            [one] => format!("{one:?}"),
            many => format!("{many:?}"),
        };
        let named =
            json!({"type": "root", "root": root.as_str(), "node": node, "selector": selector});
        if let Principal::Grant(g) = principal
            && !g.spec.may_reach_root_paths(op, node, root)
        {
            return Err(self.refuse(op, named, "no rule could cover a path in that root"));
        }
        let inv = self.load_inventory().await?;
        let mut targets = Vec::with_capacity(selectors.len());
        for selector in selectors {
            let resolved = resolve_root_file(
                self.runner.as_ref(),
                &inv,
                &self.cfg,
                principal.caller_role(),
                node,
                root,
                selector,
                guard_op,
            )
            .await;
            let resolved = self.conceal(principal, op, &named, resolved)?;
            let auth = self.authorize(principal, op, resolved)?;
            self.deny_gate(principal, op, &auth.subject)?;
            self.self_file_gate(principal, op, &auth.subject).await?;
            targets.push(auth);
        }
        if let Some(first) = targets.first() {
            self.enforce_policy(op, first.project.as_ref().map(|p| p.as_str()), reason)?;
        }
        Ok((inv, targets))
    }

    /// Whether a deny rule of `principal`'s refuses `op` on the path `path`
    /// of `node` as the caller spelled it: for the ops that take a raw path
    /// and are authorized on the node (`node.dataset_for_path`, `service.which`
    /// with a path), where no resolved path target exists to be judged.
    ///
    /// The path is normalized first (`//`, `/./` and a trailing `/` collapse),
    /// as the call itself will read it: a deny on `/a/b` must refuse
    /// `/a//b`, which the node resolves to the same path. A path that does not
    /// normalize (relative, or holding `..`) is matched as written; the call
    /// refuses such input itself.
    fn path_denied(&self, principal: &Principal, op: &str, node: &str, path: &str) -> bool {
        let spelled = hlctrl_core::fs::path::NormPath::parse(path)
            .map(|p| p.to_string())
            .unwrap_or_else(|_| path.to_string());
        denied_by_rule(
            principal,
            op,
            &OpTarget::Path {
                node: node.to_string(),
                project: None,
                path: spelled,
                root: None,
                rel_in_root: None,
            },
        )
    }

    /// A root-addressed path whose enclosing project the node could not say
    /// (`ResolvedFile::project_unknown`), or that several projects claim
    /// equally (`ResolvedFile::project_claimants`), is a path in an unknown
    /// project. A deny rule naming a project or a policy root on its node
    /// might cover it, and a deny must not be missed for want of an answer, so
    /// such a path is refused (the uniform `forbidden_by_grant`) while any
    /// such deny refuses `op` on the node. Only a grant or restricted client is
    /// held to it; a path with a resolved project, or in none, is decided by
    /// [`permits`] as usual.
    fn deny_gate(
        &self,
        principal: &Principal,
        op: &str,
        target: &ResolvedFile,
    ) -> Result<(), HlError> {
        let uncertain = target.project.is_none()
            && (target.project_unknown.is_some() || !target.project_claimants.is_empty());
        if uncertain && project_scope_denied(principal, op, &target.node) {
            return Err(self.refuse(
                op,
                json!({"type": "path", "node": target.node, "path": target.path}),
                "denied by deny rule: the path's project is unknown",
            ));
        }
        Ok(())
    }

    /// [`Self::file_targets`] for absolute paths on `node`, the operator's
    /// form for host files. A grant is refused before anything is resolved
    /// (`forbidden_by_grant`): no grant rule covers a path by its absolute
    /// spelling. A path inside a policy root resolves as that root's path;
    /// one outside every root, for a mutating `guard_op`, asks approval
    /// (trigger `write_unlisted_path`, [`Self::approve_write_unlisted_path`])
    /// as any path no `fs.allow_paths` entry covers does
    /// ([`Self::file_targets_gathering`]). A read never asks.
    async fn abs_file_targets(
        &self,
        principal: &Principal,
        op: &'static str,
        node: &str,
        selectors: &[FileSelector],
        guard_op: Operation,
        reason: Option<&str>,
    ) -> Result<(Inventory, Vec<Authorized<ResolvedFile>>), HlError> {
        let selector = match selectors {
            [one] => format!("{one:?}"),
            many => format!("{many:?}"),
        };
        let named = json!({"type": "absolute", "node": node, "selector": selector});
        if let Principal::Grant(_) = principal {
            return Err(self.refuse(op, named, "an absolute path is an operator form"));
        }
        let inv = self.load_inventory().await?;
        let mut targets = Vec::with_capacity(selectors.len());
        for selector in selectors {
            let resolved = hlctrl_core::files::target::resolve_absolute_file(
                self.runner.as_ref(),
                &inv,
                &self.cfg,
                principal.caller_role(),
                node,
                selector,
                guard_op,
            )
            .await;
            let auth = self.authorize(principal, op, resolved?)?;
            self.deny_gate(principal, op, &auth.subject)?;
            self.self_file_gate(principal, op, &auth.subject).await?;
            targets.push(auth);
        }
        if let Some(first) = targets.first() {
            self.enforce_policy(op, first.project.as_ref().map(|p| p.as_str()), reason)?;
        }
        Ok((inv, targets))
    }

    /// A write that also gives owner, group or mode (`attrs`) changes
    /// attributes too, so the same path must be covered for `file.attrs`: a
    /// grant listing only `file.edit` or `file.write` cannot chown or chmod
    /// through them.
    pub(crate) fn authorize_attrs(
        &self,
        principal: &Principal,
        written: &Authorized<ResolvedFile>,
        attrs: &AttrRequest,
    ) -> Result<(), HlError> {
        if attrs.is_empty() {
            return Ok(());
        }
        self.authorize(principal, "file.attrs", ResolvedFile::clone(written))
            .map(|_| ())
    }

    /// For a principal `authz::permits` restricts (a grant, or an OAuth
    /// operator with a `principals` client limit), a write whose parent
    /// directory is missing (`ResolvedFile::parent_missing`) creates
    /// directories as well as the file: the outermost of them (the child of
    /// the deepest directory that exists, on the way to the parent) is
    /// authorized for `op` too, so every directory the write creates lies
    /// within its rules' coverage. Run before the write, so a refusal creates
    /// nothing; refused as any path outside the rules (`forbidden_by_grant` on
    /// a `path` target). An unrestricted operator is asked nothing more: the
    /// file's own authorization covers the write.
    pub(crate) async fn authorize_created_parents(
        &self,
        principal: &Principal,
        op: &'static str,
        written: &Authorized<ResolvedFile>,
    ) -> Result<(), HlError> {
        if !written.parent_missing || !is_restricted(principal) {
            return Ok(());
        }
        let file = ResolvedFile::clone(written);
        let named = json!({"type": "path", "node": file.node, "path": file.path});
        let mut conn = hlctrl_core::priv_client::WriteConn::Calls(
            self.runner.priv_client(&file.host, &file.user),
        );
        let walked = file.nearest_existing_ancestor(&mut conn).await;
        let (Some(anchor), Some(parent)) = (
            self.conceal(principal, op, &named, walked)?,
            file.parent_ref(),
        ) else {
            // A restricted principal's rules name no path outside the roots.
            return Err(self.refuse(op, named, "a path outside every root"));
        };
        let depth = if anchor.rel.is_root() {
            0
        } else {
            anchor.rel.as_str().split('/').count()
        };
        let outermost: Vec<&str> = parent.rel.as_str().split('/').take(depth + 1).collect();
        let rel = hlctrl_priv::proto::types::RelPath::parse(&outermost.join("/")).map_err(|e| {
            HlError::InvalidInput {
                message: e.to_string(),
            }
        })?;
        let dir_ref = hlctrl_priv::proto::types::PathRef {
            root: parent.root,
            rel,
        };
        let path = file
            .policy
            .abs_path(&dir_ref)
            .ok_or_else(|| HlError::InvalidInput {
                message: format!("{} names a root the node's policy lacks", file.path),
            })?;
        let dir = ResolvedFile {
            path,
            path_ref: dir_ref.into(),
            exists: false,
            parent_missing: false,
            ..file
        };
        self.authorize(principal, op, dir).map(|_| ())
    }

    // ---- datasets ----------------------------------------------------------

    /// The node `pool` is on. An operator's (`candidates` `None`) is resolved
    /// as before ([`resolve::resolve_pool_on_node`]: the named node, or every
    /// ZFS node asked). A grant's is one of `candidates` (nodes its rules
    /// could cover the call on, from the spec alone): the named node, or the
    /// candidates asked one by one.
    async fn zfs_node(
        &self,
        op: &str,
        inv: &Inventory,
        node: Option<&str>,
        pool: &str,
        candidates: Option<&BTreeSet<String>>,
        named: &Value,
    ) -> Result<String, HlError> {
        let user = &self.cfg.deploy_user;
        // Every op that reaches here is a dataset, snapshot or sanoid op, each
        // with its capability (`ops` tests hold the table to that).
        let need = crate::ops::capability_of_op(op).unwrap_or(Capability::Datasets);
        let Some(candidates) = candidates.filter(|_| node.is_none()) else {
            let r = resolve::resolve_pool_on_node(inv, &self.runner, user, node, pool, need).await;
            return match candidates {
                None => r,
                Some(_) => self.conceal_from_grant(op, named, r),
            };
        };
        let mut hits = Vec::new();
        // A candidate that could not be asked keeps its error: a node of the
        // grant's own that is down is `unreachable`, not "the pool is not
        // here".
        let mut unreachable = None;
        for n in candidates {
            match resolve::resolve_pool_on_node(inv, &self.runner, user, Some(n), pool, need).await
            {
                Ok(_) => hits.push(n.clone()),
                Err(e @ HlError::Unreachable { .. }) => unreachable = Some(e),
                Err(_) => {}
            }
        }
        match hits.len() {
            0 => Err(unreachable.unwrap_or_else(|| {
                self.refuse(op, named.clone(), "pool on none of the grant's nodes")
            })),
            1 => Ok(hits.remove(0)),
            _ => Err(HlError::InvalidInput {
                message: format!(
                    "pool {pool:?} is on more than one node this grant covers ({}); name the node",
                    hits.join(", ")
                ),
            }),
        }
    }

    /// The name-level pre-check of a dataset op: the nodes on which a rule
    /// listing `op` could cover `dataset`; refused, before any node is
    /// asked, when there are none. `None` for an operator.
    fn dataset_candidates(
        &self,
        principal: &Principal,
        op: &str,
        node: Option<&str>,
        dataset: &str,
        named: &Value,
    ) -> Result<Option<BTreeSet<String>>, HlError> {
        let Principal::Grant(g) = principal else {
            return Ok(None);
        };
        let nodes: BTreeSet<String> = g
            .spec
            .dataset_nodes(op, node, dataset)
            .into_iter()
            .map(str::to_string)
            .collect();
        if nodes.is_empty() {
            return Err(self.refuse(op, named.clone(), "no rule covers the dataset name"));
        }
        Ok(Some(nodes))
    }

    /// Resolve `dataset` (on `node`) against the datasets its node lists
    /// ([`resolve::lookup_dataset`]) and authorize `op` on the listed one.
    pub(crate) async fn dataset_target(
        &self,
        principal: &Principal,
        op: &'static str,
        dataset: &str,
        node: Option<&str>,
    ) -> Result<Authorized<ZfsDataset>, HlError> {
        let (name, mgr, node) = self.zfs_lookup(principal, op, dataset, node, true).await?;
        self.authorize(principal, op, ZfsDataset { name, mgr, node })
    }

    /// [`Self::dataset_target`] without the listing: the name is checked and
    /// authorized, and the shared function resolves it (`sanoid.remove`).
    pub(crate) async fn dataset_target_unlisted(
        &self,
        principal: &Principal,
        op: &'static str,
        dataset: &str,
        node: Option<&str>,
    ) -> Result<Authorized<ZfsDataset>, HlError> {
        let (name, mgr, node) = self.zfs_lookup(principal, op, dataset, node, false).await?;
        self.authorize(principal, op, ZfsDataset { name, mgr, node })
    }

    /// [`Self::dataset_target`] for a snapshot: its dataset is resolved and
    /// authorized.
    pub(crate) async fn snapshot_target(
        &self,
        principal: &Principal,
        op: &'static str,
        snapshot: SnapshotName,
        node: Option<&str>,
    ) -> Result<Authorized<ZfsSnapshot>, HlError> {
        let dataset = snapshot.dataset().to_string();
        let (_, mgr, node) = self.zfs_lookup(principal, op, &dataset, node, true).await?;
        self.authorize(
            principal,
            op,
            ZfsSnapshot {
                snapshot,
                mgr,
                node,
            },
        )
    }

    /// Pre-check `dataset` by name, find its node, and look it up there.
    async fn zfs_lookup(
        &self,
        principal: &Principal,
        op: &str,
        dataset: &str,
        node: Option<&str>,
        verify: bool,
    ) -> Result<(DatasetName, ZfsManager, String), HlError> {
        let named = json!({"type": "dataset", "dataset": dataset, "node": node});
        resolve::reject_wildcard("dataset", dataset)?;
        self.zfs_only(principal, op, dataset, node).await?;
        let name = DatasetName::parse(dataset).map_err(|e| HlError::InvalidInput {
            message: e.to_string(),
        })?;
        let candidates = self.dataset_candidates(principal, op, node, &name.to_string(), &named)?;
        self.zfs_lookup_with(principal, op, &name, node, candidates, &named, verify)
            .await
    }

    /// The dataset a create would make: checked by name (the new dataset, a
    /// mountpoint, the properties; see [`grant_create_check`]) before
    /// anything is asked, then its parent resolved against the datasets the
    /// node lists, and the name the create would give it (the listed parent
    /// and the new last component) authorized together with the mountpoint.
    pub(crate) async fn dataset_create_target(
        &self,
        principal: &Principal,
        op: &'static str,
        req: CreateRequest,
        node: Option<&str>,
    ) -> Result<Authorized<NewZfsDataset>, HlError> {
        let new = req.dataset.name().clone();
        let named = json!({"type": "dataset", "dataset": new.to_string(), "node": node,
                           "mountpoint": req.params().mountpoint.as_ref().map(|m| m.as_str())});
        let Some(parent) = new.parent() else {
            return Err(HlError::InvalidInput {
                message: format!("{new} is a pool's root dataset; it cannot be created"),
            });
        };
        let mut candidates =
            self.dataset_candidates(principal, op, node, &new.to_string(), &named)?;
        if let (Principal::Grant(g), Some(nodes)) = (principal, candidates.as_mut()) {
            grant_create_check(&g.spec, op, &req, nodes)
                .map_err(|why| self.refuse(op, named.clone(), why))?;
        }
        let (parent, mgr, node) = self
            .zfs_lookup_with(principal, op, &parent, node, candidates, &named, true)
            .await?;
        let leaf = new
            .components()
            .last()
            .expect("a dataset name has components");
        let would_be =
            DatasetName::parse(&format!("{parent}/{leaf}")).map_err(|e| HlError::InvalidInput {
                message: e.to_string(),
            })?;
        self.authorize(
            principal,
            op,
            NewZfsDataset {
                would_be,
                req,
                mgr,
                node,
            },
        )
    }

    /// [`Self::zfs_lookup`] with the candidates already computed.
    #[allow(
        clippy::too_many_arguments,
        reason = "the lookup's inputs are all distinct and already computed by the callers"
    )]
    async fn zfs_lookup_with(
        &self,
        principal: &Principal,
        op: &str,
        name: &DatasetName,
        node: Option<&str>,
        candidates: Option<BTreeSet<String>>,
        named: &Value,
        verify: bool,
    ) -> Result<(DatasetName, ZfsManager, String), HlError> {
        let inv = self.load_inventory().await?;
        let found = self
            .zfs_node(op, &inv, node, name.pool(), candidates.as_ref(), named)
            .await?;
        let entry = inv.get(&found).ok_or_else(|| HlError::UnknownNode {
            node: found.clone(),
        });
        let entry = self.conceal(principal, op, named, entry)?;
        let mgr = resolve::zfs_manager_for(
            entry,
            &self.runner,
            &self.cfg.deploy_user,
            principal.caller_role(),
        )
        .await?;
        // `verify` false: the caller resolves the name itself (a stale sanoid
        // section outlives its dataset); the name is still pre-checked and
        // authorized.
        let listed = if verify {
            resolve::lookup_dataset(&mgr, &found, name).await
        } else {
            Ok(name.clone())
        };
        let listed = self.conceal(principal, op, named, listed)?;
        Ok((listed, mgr, found))
    }

    /// Refuse a btrfs path (`name` starting with `/`) given to an op that
    /// takes a ZFS name: `unsupported` on the btrfs node, or what resolving
    /// the node refuses first. A grant is pre-checked by name first, and
    /// sees only its own nodes. Anything else passes.
    pub(crate) async fn zfs_only(
        &self,
        principal: &Principal,
        op: &str,
        name: &str,
        node: Option<&str>,
    ) -> Result<(), HlError> {
        if !btrfs_target::is_btrfs_name(name) {
            return Ok(());
        }
        let named = json!({"type": "dataset", "dataset": name, "node": node});
        let candidates = self.dataset_candidates(principal, op, node, name, &named)?;
        let inv = self.load_inventory().await?;
        let need = crate::ops::capability_of_op(op).unwrap_or(Capability::Datasets);
        let e = match btrfs_target::resolve_btrfs_node(&inv, node, need, candidates.as_ref()) {
            Err(e) => e,
            // The op's capability is one btrfs has: the caller should have
            // dispatched to its btrfs command.
            Ok(n) => HlError::InvalidInput {
                message: format!("internal: {op} on btrfs node {n:?} reached its ZFS command"),
            },
        };
        self.conceal(principal, op, &named, Err(e))
    }

    /// The node and manager of a btrfs path: checked by name (a grant needs
    /// a node rule listing `op`: a dataset rule names a ZFS dataset), then
    /// its node resolved ([`btrfs_target::resolve_btrfs_node`], among a
    /// grant's own nodes).
    async fn btrfs_lookup(
        &self,
        principal: &Principal,
        op: &str,
        path: &str,
        node: Option<&str>,
    ) -> Result<(BtrfsManager, String), HlError> {
        let named = json!({"type": "dataset", "dataset": path, "node": node});
        let candidates = self.dataset_candidates(principal, op, node, path, &named)?;
        let inv = self.load_inventory().await?;
        let need = crate::ops::capability_of_op(op).unwrap_or(Capability::Datasets);
        let found = btrfs_target::resolve_btrfs_node(&inv, node, need, candidates.as_ref());
        let found = self.conceal(principal, op, &named, found)?;
        let entry = inv.get(&found).ok_or_else(|| HlError::UnknownNode {
            node: found.clone(),
        });
        let entry = self.conceal(principal, op, &named, entry)?;
        let mgr = btrfs_target::btrfs_manager_for(
            entry,
            &self.runner,
            &self.cfg.deploy_user,
            principal.caller_role(),
        )
        .await?;
        Ok((mgr, found))
    }

    /// A btrfs subvolume path, resolved to its node and authorized for `op`.
    pub(crate) async fn btrfs_target(
        &self,
        principal: &Principal,
        op: &'static str,
        path: &str,
        node: Option<&str>,
    ) -> Result<Authorized<BtrfsSubvolume>, HlError> {
        let path = SubvolumePath::parse(path)?;
        let (mgr, node) = self
            .btrfs_lookup(principal, op, &path.to_string(), node)
            .await?;
        self.authorize(principal, op, BtrfsSubvolume { path, mgr, node })
    }

    /// A btrfs `pre-` snapshot path, resolved to its node and authorized for
    /// `op` on its subvolume.
    pub(crate) async fn btrfs_snapshot_target(
        &self,
        principal: &Principal,
        op: &'static str,
        snapshot: &str,
        node: Option<&str>,
    ) -> Result<Authorized<BtrfsSnapshot>, HlError> {
        let snapshot = BtrfsSnapshotPath::parse(snapshot)?;
        let (mgr, node) = self
            .btrfs_lookup(principal, op, &snapshot.subvolume().to_string(), node)
            .await?;
        self.authorize(
            principal,
            op,
            BtrfsSnapshot {
                snapshot,
                mgr,
                node,
            },
        )
    }
}

/// The properties a grant may set or inherit, on a create or with
/// `homelab_dataset_set`: those that change only how the dataset itself
/// stores data or what it may take. Never a reservation (space taken from
/// everything else in the pool), a user property (which other tooling acts
/// on), or anything that places or shares the dataset (`mountpoint` is its
/// own argument, checked against the grant's rules; `sharenfs`, which exports
/// the dataset to the network, is an operator's alone; `sharesmb` is not
/// settable at all).
pub(crate) const GRANT_SETTABLE_PROPS: &[&str] = &[
    "compression",
    "recordsize",
    "atime",
    "relatime",
    "quota",
    "refquota",
    "xattr",
    "acltype",
];

/// Whether a grant may set `prop` ([`GRANT_SETTABLE_PROPS`]).
pub(crate) fn grant_may_set(prop: &SetProp) -> bool {
    matches!(prop, SetProp::Native(_)) && GRANT_SETTABLE_PROPS.contains(&prop.as_str())
}

/// What a grant's create must also satisfy, by name, before anything is
/// asked: every property is one a grant may set, and a mountpoint, when the
/// call names one, is covered on the candidate node by a rule listing `op`
/// (a node rule, or a path rule not tied to a project). `nodes` is narrowed
/// to the candidates that cover the mountpoint.
fn grant_create_check(
    spec: &grants::GrantSpec,
    op: &str,
    req: &CreateRequest,
    nodes: &mut BTreeSet<String>,
) -> Result<(), String> {
    let params = req.params();
    if let Some(p) = params.props.keys().find(|p| !grant_may_set(p)) {
        return Err(format!(
            "property {} is not settable by a grant",
            p.as_str()
        ));
    }
    if let Some(mp) = &params.mountpoint {
        nodes.retain(|n| {
            spec.allows(
                op,
                &OpTarget::Mountpoint {
                    node: n.clone(),
                    path: mp.as_str().to_string(),
                },
            )
        });
        if nodes.is_empty() {
            return Err(format!("no rule covers mountpoint {}", mp.as_str()));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Acting: every grantable tool's action, behind its witness
// ---------------------------------------------------------------------------

impl HomelabServer {
    // ---- compose -----------------------------------------------------------

    /// What the compose removal `auth` was authorized for would do, from the
    /// reads the removal does first: the project's containers, the images and
    /// networks it would take, and nothing else. No lock is opened, no compose
    /// command runs, nothing is snapshotted and nothing is logged. The witness
    /// must have been made for the preflight's own op key, so a grant that
    /// allows the removal does not allow this unless it says so.
    pub(crate) async fn compose_remove_preflight_of(
        &self,
        auth: &Authorized<Compose>,
        inv: &Inventory,
        operation: hlctrl_core::discovery::RemoveOp,
        services: &[String],
        target: hlctrl_core::discovery::TargetMatch,
    ) -> Result<hlctrl_core::discovery::RemovePreflight, HlError> {
        auth.require(COMPOSE_REMOVE_PREFLIGHT_OP)?;
        let m = &auth.project;
        hlctrl_core::discovery::remove_preflight(
            self.runner.as_ref(),
            inv,
            &self.cfg,
            &m.node,
            &m.project,
            &auth.caller(),
            operation,
            services,
            Some(target),
            &BTreeSet::new(),
        )
        .await
    }

    /// The stopped containers that need a network the `down` or `rmi` `auth`
    /// was authorized for takes away, read before it runs: for its approval
    /// and its result. `None` for any other op, which removes no network.
    pub(crate) async fn compose_removal_needs(
        &self,
        auth: &Authorized<Compose>,
        inv: &Inventory,
    ) -> Option<hlctrl_core::lifecycle::network_users::NetworkNeeds> {
        if !matches!(auth.op(), "compose.down" | "compose.rmi") {
            return None;
        }
        let m = &auth.project;
        hlctrl_core::lifecycle::network_users::removal_needs(
            self.runner.as_ref(),
            inv,
            &self.cfg,
            &auth.caller(),
            &m.node,
            &BTreeSet::from([m.project.clone()]),
        )
        .await
        .remove(&m.project)
    }

    /// Run the authorized op on the authorized project, on exactly the
    /// services it was authorized for (none: the whole project): the
    /// project's one result, keyed as the scheduler keys it, with the node
    /// it ran on. `signal` is the signal of a `compose.kill` and `None` for
    /// every other op; any other pairing is refused.
    ///
    /// `narrow_to` runs a subset of what was authorized: a whole-project
    /// authorization narrowed to the one service the caller's name denoted
    /// (`homelab_compose_remove`'s `rm`, #356). It never widens one: a run
    /// that already names services refuses it.
    pub(crate) async fn compose_run(
        &self,
        inv: &Inventory,
        auth: &Authorized<Compose>,
        signal: Option<hlctrl_core::priv_client::proto::docker_ops::Signal>,
        build: hlctrl_compose::model::BuildOpts,
        force_recreate: bool,
        narrow_to: &[String],
    ) -> Result<ComposeRun, HlError> {
        use hlctrl_compose::model::ComposeCmd;
        if force_recreate && !matches!(auth.op(), "compose.up" | "compose.rebuild") {
            return Err(HlError::denied(format!(
                "internal: force_recreate cannot run with {}",
                auth.op()
            )));
        }
        if build.any() && auth.op() != "compose.rebuild" {
            return Err(HlError::denied(format!(
                "internal: build options cannot run with {}",
                auth.op()
            )));
        }
        let cmd = match (auth.op(), signal) {
            ("compose.up", None) => ComposeCmd::Up,
            ("compose.start", None) => ComposeCmd::Start,
            ("compose.stop", None) => ComposeCmd::Stop,
            ("compose.restart", None) => ComposeCmd::Restart,
            ("compose.down", None) => ComposeCmd::Down,
            ("compose.pull", None) => ComposeCmd::Pull,
            ("compose.rebuild", None) => ComposeCmd::Rebuild(build),
            ("compose.rm", None) => ComposeCmd::Rm,
            ("compose.rmi", None) => ComposeCmd::Rmi,
            ("compose.kill", Some(s)) => ComposeCmd::Kill(s),
            (other, _) => {
                return Err(HlError::denied(format!(
                    "internal: an authorization for {other} cannot run this compose operation"
                )));
            }
        };
        let m = &auth.project;
        if !narrow_to.is_empty() && !auth.services.is_empty() {
            return Err(HlError::denied(
                "internal: a run that already names services cannot be narrowed further",
            ));
        }
        let services = if narrow_to.is_empty() {
            auth.services.clone()
        } else {
            narrow_to.to_vec()
        };
        let entry = node_entry(inv, &m.node)?;
        let target = hlctrl_compose::model::ComposeTarget::new(
            &m.node,
            &m.project,
            &entry.ssh_host,
            &self.cfg.deploy_user,
            &m.compose_path,
            auth.caller(),
        )
        .with_services(services)
        .with_force_recreate(force_recreate);
        let (node, key) = (target.node.clone(), target.key.clone());
        let graph = crate::single_target_graph(&key);
        let (tx, rx) = tokio::sync::mpsc::channel::<hlctrl_compose::event::RunEvent>(256);
        // The run's events become MCP progress when the client sent a
        // progress token (only closed values; never compose's output), so a
        // long, quiet pull does not trip the client's idle timeout. The
        // forwarder reads them without ever waiting on the client, so a slow
        // one cannot hold up the run. Without a token the receiver is
        // dropped here, and the run's sends fail and stop at once.
        let forwarder = match crate::progress::current() {
            Some(sink) => {
                let (stop, stopped) = tokio::sync::oneshot::channel();
                let task = tokio::spawn(crate::progress::forward(
                    rx,
                    auth.op(),
                    sink,
                    crate::progress::Timing::DEFAULT,
                    stopped,
                ));
                Some((stop, task))
            }
            None => {
                drop(rx);
                None
            }
        };
        let results = self
            .scheduler
            .run(
                std::sync::Arc::clone(&self.runner),
                vec![target],
                cmd,
                &graph,
                tx,
            )
            .await;
        if let Some((stop, task)) = forwarder {
            crate::progress::finish(stop, task).await;
        }
        Ok(ComposeRun { node, key, results })
    }

    // ---- logs --------------------------------------------------------------

    /// Read the logs of the container `auth` authorizes for
    /// [`LOGS_OP`], as `plan` routes them: `docker.logs`, or Loki with the
    /// selector naming the resolved container ([`GatedLoki::container`]). `loki` is
    /// the call's snapshot of [`LiveLoki::current`], the one its plan was made with.
    pub(crate) async fn read_logs(
        &self,
        inv: &Inventory,
        auth: Authorized<Container>,
        plan: &ContainerLogs,
        loki: Option<&GatedLoki>,
    ) -> Result<hlctrl_core::types::LogsResult, HlError> {
        auth.require(LOGS_OP)?;
        let loki = loki.map(|l| l.container(&auth)).transpose()?;
        read_container_logs(
            self.runner.as_ref(),
            inv,
            &self.cfg,
            auth.caller(),
            loki,
            auth.subject.0,
            plan,
        )
        .await
    }

    /// Read the host journal (or one unit's) of the node `auth` authorizes
    /// for [`HOST_LOGS_OP`], from Loki ([`GatedLoki::host`]): the call's snapshot
    /// `loki` of [`LiveLoki::current`]. Alloy redacts the lines before Loki holds
    /// them, so they are returned as they are ([`read_host_logs`]).
    pub(crate) async fn read_node_logs(
        &self,
        auth: &Authorized<Node>,
        plan: &HostLogs,
        loki: Option<&GatedLoki>,
    ) -> Result<hlctrl_core::types::LogsResult, HlError> {
        auth.require(HOST_LOGS_OP)?;
        let loki = loki.map(|l| l.host(auth, plan)).transpose()?;
        read_host_logs(loki, plan).await
    }

    // ---- inspect -----------------------------------------------------------

    pub(crate) async fn inspect_container(
        &self,
        inv: &Inventory,
        auth: Authorized<Container>,
    ) -> Result<hlctrl_core::types::InspectResult, HlError> {
        auth.require("container.inspect")?;
        inspect_of(
            self.runner.as_ref(),
            inv,
            &self.cfg,
            auth.caller(),
            auth.subject.0,
        )
        .await
    }

    // ---- exec --------------------------------------------------------------

    /// Run `req` in the authorized container (`docker.exec`). The container
    /// sent is the name discovery resolved, never the caller's string.
    ///
    /// A grant's exec into a container of this server's own compose project
    /// is refused (`self_target`) before anything reaches the helper: a
    /// command inside it runs with the server's credentials and secrets. An
    /// admin's was asked for (`approve_exec`, trigger `self_target`).
    ///
    /// The call's audit row records the container target with the argv
    /// ([`crate::exec_recorded_argv`]: the array, or past 1 KiB its JSON
    /// text cut there with `argv_truncated`), noted before the run (so a
    /// run that fails still records what was attempted) and again after it
    /// with the exit code, duration, output size and the timeout and
    /// truncation flags.
    pub(crate) async fn docker_exec_on(
        &self,
        inv: &Inventory,
        auth: &Authorized<Container>,
        req: node_ops::ExecRequest,
    ) -> Result<node_ops::CommandResult, HlError> {
        auth.require("docker.exec")?;
        let m = &auth.subject.0;
        if let CallerRole::Tenant(_) = auth.caller()
            && let Some(id) = self.own_project(m)
        {
            return Err(HlError::SelfTarget {
                message: format!(
                    "'{}' is a container of this server's own compose project '{}' on {}: \
                     a command inside it runs with this server's credentials and secrets, \
                     which a grant cannot reach",
                    m.container, id.project, id.node
                ),
            });
        }
        let mut noted = json!(container_of(m));
        let argv: Vec<&str> = req.argv.iter().map(|a| a.as_str()).collect();
        let (argv, cut) = crate::exec_recorded_argv(&argv);
        noted["argv"] = argv;
        if cut {
            noted["argv_truncated"] = json!(true);
        }
        audit::note_allowed(auth.op, noted.clone());
        let container =
            hlctrl_core::priv_client::proto::docker_ops::ContainerRef::parse(&m.container)
                .map_err(|e| HlError::InvalidInput {
                    message: e.to_string(),
                })?;
        let out = node_ops::docker_exec(
            self.runner.as_ref(),
            inv,
            &self.cfg.deploy_user,
            &m.node,
            auth.caller().role_for_label(&m.project),
            container,
            req,
        )
        .await?;
        noted["exit_code"] = json!(out.exit_code);
        noted["duration_ms"] = json!(out.duration_ms);
        noted["stdout_bytes"] = json!(out.stdout.len());
        noted["stderr_bytes"] = json!(out.stderr.len());
        noted["timed_out"] = json!(out.timed_out);
        noted["truncated"] = json!(out.truncated);
        audit::note_allowed(auth.op, noted);
        Ok(out)
    }

    /// Write `bytes` at `req.path` in the authorized container
    /// (`docker.copy_in`). The container sent is the name discovery resolved,
    /// never the caller's string.
    ///
    /// A grant's copy into a container of this server's own compose project is
    /// refused (`self_target`) before anything reaches the helper: a file
    /// there lands beside the server's credentials and secrets, and the
    /// container may read it. An admin's was asked for (`approve_copy_in`,
    /// trigger `self_target`).
    ///
    /// The call's audit row records the container target with the path, the
    /// size and the digest — never a byte of the content — noted before the
    /// write and again after it with `replaced` and `verified`.
    pub(crate) async fn copy_in_on(
        &self,
        inv: &Inventory,
        auth: &Authorized<Container>,
        req: node_ops::CopyInRequest,
        bytes: &[u8],
    ) -> Result<node_ops::CopyInOutcome, HlError> {
        auth.require("docker.copy_in")?;
        let m = &auth.subject.0;
        if let CallerRole::Tenant(_) = auth.caller()
            && let Some(id) = self.own_project(m)
        {
            return Err(HlError::SelfTarget {
                message: format!(
                    "'{}' is a container of this server's own compose project '{}' on {}: a \
                     file written there is one the server reads with its own credentials and \
                     secrets, which a grant cannot reach",
                    m.container, id.project, id.node
                ),
            });
        }
        let mut noted = json!(container_of(m));
        noted["path"] = json!(req.path.as_str());
        noted["size"] = json!(req.size.get());
        noted["sha256"] = json!(req.sha256.as_str());
        noted["overwrite"] = json!(req.overwrite);
        audit::note_allowed(auth.op, noted.clone());
        let container =
            hlctrl_core::priv_client::proto::docker_ops::ContainerRef::parse(&m.container)
                .map_err(|e| HlError::InvalidInput {
                    message: e.to_string(),
                })?;
        let out = node_ops::docker_copy_in(
            self.runner.as_ref(),
            inv,
            &self.cfg.deploy_user,
            &m.node,
            auth.caller().role_for_label(&m.project),
            container,
            req,
            bytes,
        )
        .await?;
        noted["replaced"] = json!(out.replaced);
        noted["verified"] = json!(out.verified);
        audit::note_allowed(auth.op, noted);
        Ok(out)
    }

    /// Run `req` in a new container of compose service `service` of the
    /// authorized project (`compose.oneshot`). The project sent is the one
    /// discovery resolved, never the caller's string; the helper resolves
    /// `service` against the project's own rendered services.
    ///
    /// The call's audit row records the project target with the compose
    /// service and the argv (as [`Self::docker_exec_on`]), noted before the
    /// run and again after it with the exit code, duration, output size, the
    /// timeout and truncation flags and `container_left`.
    pub(crate) async fn compose_oneshot_on(
        &self,
        inv: &Inventory,
        auth: &Authorized<Project>,
        service: hlctrl_core::priv_client::proto::types::ServiceName,
        req: node_ops::ExecRequest,
    ) -> Result<node_ops::CommandResult, HlError> {
        auth.require("compose.oneshot")?;
        let m = &auth.subject.0;
        let mut noted = json!(project_of(m));
        noted["compose_service"] = json!(service.as_str());
        let argv: Vec<&str> = req.argv.iter().map(|a| a.as_str()).collect();
        let (argv, cut) = crate::exec_recorded_argv(&argv);
        noted["argv"] = argv;
        if cut {
            noted["argv_truncated"] = json!(true);
        }
        audit::note_allowed(auth.op, noted.clone());
        let project = node_ops::oneshot_project(m)?;
        let out = node_ops::compose_oneshot(
            self.runner.as_ref(),
            inv,
            &self.cfg.deploy_user,
            &m.node,
            auth.caller(),
            project,
            service,
            req,
        )
        .await?;
        noted["exit_code"] = json!(out.exit_code);
        noted["duration_ms"] = json!(out.duration_ms);
        noted["stdout_bytes"] = json!(out.stdout.len());
        noted["stderr_bytes"] = json!(out.stderr.len());
        noted["timed_out"] = json!(out.timed_out);
        noted["truncated"] = json!(out.truncated);
        noted["container_left"] = json!(out.container_left);
        audit::note_allowed(auth.op, noted);
        Ok(out)
    }

    /// Start `req` in a new, detached container of compose service `service`
    /// of the authorized project (`compose.job_start`) and leave it. The
    /// project sent is the one discovery resolved, never the caller's string;
    /// the helper resolves `service` against the project's own rendered
    /// services and names the container.
    ///
    /// The call's audit row records the project target with the compose
    /// service and the argv (as [`Self::compose_oneshot_on`]), noted before
    /// the run and again after it with the job id and the container.
    pub(crate) async fn job_start_on(
        &self,
        inv: &Inventory,
        auth: &Authorized<Project>,
        service: hlctrl_core::priv_client::proto::types::ServiceName,
        req: node_ops::JobRequest,
    ) -> Result<hlctrl_core::priv_client::proto::docker_ops::JobStartResult, HlError> {
        auth.require("compose.job")?;
        let m = &auth.subject.0;
        let mut noted = json!(project_of(m));
        noted["compose_service"] = json!(service.as_str());
        let argv: Vec<&str> = req.argv.iter().map(|a| a.as_str()).collect();
        let (argv, cut) = crate::exec_recorded_argv(&argv);
        noted["argv"] = argv;
        if cut {
            noted["argv_truncated"] = json!(true);
        }
        audit::note_allowed(auth.op, noted.clone());
        let project = node_ops::oneshot_project(m)?;
        let out = node_ops::job_start(
            self.runner.as_ref(),
            inv,
            &self.cfg.deploy_user,
            &m.node,
            auth.caller(),
            project,
            service,
            req,
        )
        .await?;
        noted["job_id"] = json!(out.job_id);
        noted["container"] = json!(out.container);
        audit::note_allowed(auth.op, noted);
        Ok(out)
    }

    /// List the jobs of the authorized project (`job.read`). The project sent
    /// is the one discovery resolved, never the caller's string; `job_id`
    /// narrows the answer to one job and is already validated.
    ///
    /// The audit row records the project target, and the job id when the call
    /// named one. Nothing is changed, so nothing more is noted.
    pub(crate) async fn job_status_on(
        &self,
        inv: &Inventory,
        auth: &Authorized<Project>,
        job_id: Option<&str>,
    ) -> Result<Vec<hlctrl_core::node_ops::JobStatus>, HlError> {
        auth.require("job.read")?;
        let m = &auth.subject.0;
        let mut noted = json!(project_of(m));
        if let Some(id) = job_id {
            noted["job_id"] = json!(id);
        }
        audit::note_allowed(auth.op, noted);
        let project = node_ops::oneshot_project(m)?;
        node_ops::job_status(
            self.runner.as_ref(),
            inv,
            &self.cfg.deploy_user,
            &m.node,
            auth.caller(),
            &project,
            job_id,
        )
        .await
    }

    /// Remove the job `job_id` of the authorized project (`job.remove`),
    /// stopping it first when `stop`. The project sent is the one discovery
    /// resolved; the container is the one `node_ops::job_remove` enumerates
    /// from the project's own listing, never a caller's string.
    ///
    /// The audit row records the project target with the job id, and after the
    /// removal the container and the read-back.
    pub(crate) async fn job_remove_on(
        &self,
        inv: &Inventory,
        auth: &Authorized<Project>,
        job_id: &str,
        stop: bool,
    ) -> Result<hlctrl_core::node_ops::JobRemoval, HlError> {
        auth.require("job.remove")?;
        let m = &auth.subject.0;
        let mut noted = json!(project_of(m));
        noted["job_id"] = json!(job_id);
        noted["stop"] = json!(stop);
        audit::note_allowed(auth.op, noted.clone());
        let project = node_ops::oneshot_project(m)?;
        let out = node_ops::job_remove(
            self.runner.as_ref(),
            inv,
            &self.cfg.deploy_user,
            &m.node,
            auth.caller(),
            &project,
            job_id,
            stop,
        )
        .await?;
        noted["container"] = json!(out.container);
        noted["service"] = json!(out.service);
        noted["exists"] = out.exists.to_value();
        audit::note_allowed(auth.op, noted);
        Ok(out)
    }

    // ---- files -------------------------------------------------------------

    /// List the authorized directory (`file.list`). The directory itself was
    /// authorized as one path; an entry up to the listing depth below it is
    /// shown unless one of the `principal`'s deny rules covers it, so that
    /// listing a directory above a refused subtree neither names nor sizes
    /// what is inside it. A refused entry is counted among the hidden ones.
    pub(crate) async fn list_dir_of(
        &self,
        principal: &Principal,
        auth: &Authorized<ResolvedFile>,
        depth: Option<u32>,
    ) -> Result<hlctrl_core::files::model::ListResult, HlError> {
        auth.require("file.list")?;
        let keep = |path: &str, rel: &str| entry_visible(principal, "file.list", auth, path, rel);
        list_dir_filtered(self.runner.as_ref(), auth, depth, &keep).await
    }

    pub(crate) async fn read_file_of(
        &self,
        auth: &Authorized<ResolvedFile>,
    ) -> Result<hlctrl_core::files::model::ReadResult, HlError> {
        auth.require("file.read")?;
        read_file(self.runner.as_ref(), auth).await
    }

    /// Edit the authorized file (`file.edit`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn edit_file_of(
        &self,
        inv: &Inventory,
        auth: &Authorized<ResolvedFile>,
        read_sha256: &str,
        edit: &FileEdit,
        attrs: &AttrRequest,
        holder: Holder,
        gate: hlctrl_core::approval_gate::WriteGate<'_>,
    ) -> Result<FileChange, HlError> {
        auth.require("file.edit")?;
        let entry = node_entry(inv, &auth.node)?;
        edit_file(
            self.runner.as_ref(),
            entry,
            auth,
            read_sha256,
            edit,
            attrs,
            holder,
            gate,
        )
        .await
    }

    /// Write the authorized file in full (`file.write`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn write_whole_of(
        &self,
        inv: &Inventory,
        auth: &Authorized<ResolvedFile>,
        read_sha256: Option<&str>,
        content: &str,
        attrs: &AttrRequest,
        holder: Holder,
        gate: hlctrl_core::approval_gate::WriteGate<'_>,
    ) -> Result<FileChange, HlError> {
        auth.require("file.write")?;
        let entry = node_entry(inv, &auth.node)?;
        write_whole(
            self.runner.as_ref(),
            entry,
            auth,
            read_sha256,
            content,
            attrs,
            holder,
            gate,
            hlctrl_core::files::apply::MissingParents::Create,
        )
        .await
    }

    pub(crate) async fn change_attrs_of(
        &self,
        auth: &Authorized<ResolvedFile>,
        attrs: &AttrRequest,
    ) -> Result<AttrsChange, HlError> {
        auth.require("file.attrs")?;
        change_attrs(self.runner.as_ref(), auth, attrs).await
    }

    pub(crate) async fn remove_file_of(
        &self,
        inv: &Inventory,
        auth: &Authorized<ResolvedFile>,
        expect: hlctrl_core::priv_client::proto::types::RemoveExpect,
        holder: Holder,
    ) -> Result<file_remove::Change, HlError> {
        auth.require("file.remove")?;
        let entry = node_entry(inv, &auth.node)?;
        file_remove::remove_file(self.runner.as_ref(), entry, auth, expect, holder).await
    }

    pub(crate) async fn remove_dir_of(
        &self,
        inv: &Inventory,
        auth: &Authorized<ResolvedFile>,
        holder: Holder,
    ) -> Result<file_remove::Change, HlError> {
        auth.require("dir.remove")?;
        let entry = node_entry(inv, &auth.node)?;
        file_remove::remove_dir(self.runner.as_ref(), entry, auth, holder).await
    }

    /// What `dir.remove_tree` of `auth` would take: the helper's dry run,
    /// which removes nothing.
    pub(crate) async fn preview_dir_tree_of(
        &self,
        auth: &Authorized<ResolvedFile>,
    ) -> Result<file_remove::TreeSize, HlError> {
        auth.require("dir.remove_tree")?;
        file_remove::preview_dir_tree(self.runner.as_ref(), auth).await
    }

    /// What removing `auth` would do, from the reads the removal does first:
    /// no lock, no snapshot, no changelog. The witness must have been made for
    /// the preflight's own op key, so a grant that allows the removal does not
    /// allow this unless it says so, and the tree preflight — which names what
    /// a tenant may not list — stays the admin's.
    pub(crate) async fn preflight_removal_of(
        &self,
        principal: &Principal,
        auth: &Authorized<ResolvedFile>,
        op: &str,
        kind: hlctrl_core::files::model::EntryKind,
        recursive: bool,
    ) -> Result<file_remove::Preflight, HlError> {
        auth.require(op)?;
        // The entries it names are the directory's own: one a deny rule
        // covers is counted, not named, as in a listing: judged as the
        // preflight's op and as `file.list`, which a deny on `@read` names.
        let keep = |path: &str, rel: &str| {
            entry_visible(principal, op, auth, path, rel)
                && entry_visible(principal, "file.list", auth, path, rel)
        };
        file_remove::preflight_filtered(self.runner.as_ref(), auth, kind, recursive, &keep).await
    }

    pub(crate) async fn remove_dir_tree_of(
        &self,
        inv: &Inventory,
        auth: &Authorized<ResolvedFile>,
        holder: Holder,
    ) -> Result<(file_remove::Change, file_remove::TreeSize), HlError> {
        auth.require("dir.remove_tree")?;
        let entry = node_entry(inv, &auth.node)?;
        file_remove::remove_dir_tree(self.runner.as_ref(), entry, auth, holder).await
    }

    pub(crate) async fn create_dir_of(
        &self,
        inv: &Inventory,
        auth: &Authorized<ResolvedFile>,
        attrs: &AttrRequest,
        holder: Holder,
    ) -> Result<(file_remove::Change, bool), HlError> {
        auth.require("dir.create")?;
        let entry = node_entry(inv, &auth.node)?;
        file_remove::create_dir(self.runner.as_ref(), entry, auth, attrs, holder).await
    }

    pub(crate) async fn rename_file_of(
        &self,
        inv: &Inventory,
        from: &Authorized<ResolvedFile>,
        to: &Authorized<ResolvedFile>,
        holder: Holder,
    ) -> Result<file_remove::Change, HlError> {
        from.require("file.rename")?;
        to.require("file.rename")?;
        note_pair(from, to);
        let entry = node_entry(inv, &from.node)?;
        file_remove::rename_file(self.runner.as_ref(), entry, from, to, holder).await
    }

    // ---- secrets -----------------------------------------------------------

    pub(crate) async fn list_secrets_of(
        &self,
        inv: &Inventory,
        auth: Authorized<Project>,
    ) -> Result<hlctrl_core::files::model::SecretListResult, HlError> {
        auth.require("secret.list")?;
        let runner: &dyn SshRunner = self.runner.as_ref();
        let dir = resolve_dir_matched(runner, inv, &self.cfg, auth.caller(), auth.subject.0, None)
            .await?;
        list_secrets(runner, dir).await
    }

    /// The authorized project's baseline (`compose.baseline`), read for the
    /// caller's role: a tenant's is confined to the project by the helper
    /// too.
    pub(crate) async fn compose_baseline_of(
        &self,
        inv: &Inventory,
        auth: Authorized<Project>,
    ) -> Result<hlctrl_core::priv_client::proto::docker_ops::BaselineView, HlError> {
        auth.require("compose.baseline")?;
        let m = &auth.subject.0;
        let entry = node_entry(inv, &m.node)?;
        let project = node_ops::oneshot_project(m)?;
        hlctrl_core::compose_baseline::baseline(
            self.runner.as_ref(),
            &entry.ssh_host,
            &self.cfg.deploy_user,
            &project,
            auth.caller().role_for([&project]),
        )
        .await
    }

    /// The authorized project's compose standards report
    /// (`compose.standards`): a dry run judged for the caller, then the
    /// findings. A read: it refuses no one ([`hlctrl_core::standards::report`]).
    pub(crate) async fn compose_standards_of(
        &self,
        inv: &Inventory,
        auth: Authorized<Project>,
    ) -> Result<Value, HlError> {
        auth.require("compose.standards")?;
        let m = &auth.subject.0;
        let entry = node_entry(inv, &m.node)?;
        let project = node_ops::oneshot_project(m)?;
        let policy = self.policy.current();
        let report = hlctrl_core::standards::project_report(
            self.runner.as_ref(),
            policy.standards(),
            &m.node,
            entry.lan_ip,
            &entry.ssh_host,
            &self.cfg.deploy_user,
            &project,
            auth.caller().role_for([&project]),
        )
        .await?;
        Ok(standards_value(&m.node, &m.project, report.as_ref()))
    }

    /// `homelab_compose_standards` without a service: every compose project
    /// on `node` (every helper node when `None`) the gate keeps, each with
    /// its report, and the nodes or projects that could not be read. Each
    /// project is read for the caller [`crate::role::caller_for`] resolves
    /// for that project alone (a grant's own allowance there). A grant that
    /// keeps none is refused like any call outside its scope.
    pub(crate) async fn standards_listed(
        &self,
        gate: &ListGate,
        node: Option<&str>,
    ) -> Result<(Vec<Value>, Vec<Value>), HlError> {
        let principal = gate.principal();
        let named = json!({"type": "node", "node": node});
        let scope = self.list_scope(gate, node, &named)?;
        let inv = self.load_inventory().await?;
        if let Some(n) = node
            && inv.get(n).is_none()
        {
            return Err(HlError::UnknownNode {
                node: n.to_string(),
            });
        }
        let policy = self.policy.current();
        let runner: &dyn SshRunner = self.runner.as_ref();
        let mut projects = Vec::new();
        let mut errors = Vec::new();
        for (name, entry) in inv.helper_nodes() {
            if node.is_some_and(|n| n != name) || scope.as_ref().is_some_and(|s| !s.contains(name))
            {
                continue;
            }
            let roots = match discovery::project_roots(runner, &inv, &self.cfg, name).await {
                Ok(r) => r,
                Err(e) => {
                    errors.push(json!({"node": name, "error": hlctrl_core::error::envelope(&e)}));
                    continue;
                }
            };
            for (project, root) in roots {
                let target = OpTarget::Project {
                    node: name.to_string(),
                    project: project.clone(),
                    root: Some(root),
                };
                if !gate.keep(&target) {
                    continue;
                }
                let Ok(pn) = hlctrl_core::priv_client::proto::types::ProjectName::parse(&project)
                else {
                    continue;
                };
                // Each project is judged with its own allowance, as the
                // single-project call is: never an empty one.
                let caller =
                    crate::role::caller_for(principal, std::slice::from_ref(&target), &[], &policy);
                match hlctrl_core::standards::project_report(
                    runner,
                    policy.standards(),
                    name,
                    entry.lan_ip,
                    &entry.ssh_host,
                    &self.cfg.deploy_user,
                    &pn,
                    caller.role_for([&pn]),
                )
                .await
                {
                    Ok(r) => projects.push(standards_value(name, &project, r.as_ref())),
                    // A directory with no compose file yet has nothing to check.
                    Err(HlError::Helper { error, .. })
                        if error.data.get("reason").and_then(Value::as_str)
                            == Some("no_compose_file") => {}
                    Err(e) => errors.push(json!({
                        "node": name, "project": project,
                        "error": hlctrl_core::error::envelope(&e),
                    })),
                }
            }
        }
        if projects.is_empty() && errors.is_empty() && matches!(principal, Principal::Grant(_)) {
            return Err(self.refuse(gate.op, named, "no project in scope"));
        }
        Ok((projects, errors))
    }

    pub(crate) async fn secret_set_of(
        &self,
        inv: &Inventory,
        auth: Authorized<Project>,
        req: SecretWrite<'_>,
    ) -> Result<hlctrl_core::files::secrets::SecretWritten, HlError> {
        auth.require("secret.set")?;
        secret_set_matched(
            self.runner.as_ref(),
            inv,
            &self.cfg,
            auth.caller(),
            auth.subject.0,
            req,
        )
        .await
    }

    /// The dry run of `secret.set`: resolves the reference and reports its
    /// metadata. Reaches no node and writes nothing.
    pub(crate) async fn secret_check_of(
        &self,
        auth: &Authorized<Global>,
        resolver: &OpResolver,
        op_ref: &OpRef,
        key: Option<&EnvKey>,
        transform: SecretTransform,
    ) -> Result<SecretCheck, HlError> {
        auth.require("secret.check")?;
        secret_check(resolver, op_ref, key, transform).await
    }

    pub(crate) async fn secret_generate_of(
        &self,
        inv: &Inventory,
        auth: Authorized<Project>,
        req: GenerateRequest<'_>,
    ) -> Result<hlctrl_core::files::secrets::SecretWritten, HlError> {
        auth.require("secret.generate")?;
        secret_generate_matched(
            self.runner.as_ref(),
            inv,
            &self.cfg,
            auth.caller(),
            auth.subject.0,
            req,
        )
        .await
    }

    /// `secret.wire` in the authorized project: its compose file edited
    /// through `gate`, the caller's write gate.
    pub(crate) async fn secret_wire_of(
        &self,
        inv: &Inventory,
        auth: Authorized<Project>,
        req: hlctrl_core::files::wire::WireRequest<'_>,
        gate: hlctrl_core::approval_gate::WriteGate<'_>,
    ) -> Result<hlctrl_core::files::wire::Wired, HlError> {
        auth.require("secret.wire")?;
        hlctrl_core::files::wire::secret_wire_matched(
            self.runner.as_ref(),
            inv,
            &self.cfg,
            auth.caller(),
            auth.subject.0,
            req,
            gate,
        )
        .await
    }

    pub(crate) async fn secret_delete_of(
        &self,
        inv: &Inventory,
        auth: Authorized<Project>,
        req: DeleteRequest<'_>,
    ) -> Result<SecretDeleted, HlError> {
        auth.require("secret.delete")?;
        secret_delete_matched(
            self.runner.as_ref(),
            inv,
            &self.cfg,
            auth.caller(),
            auth.subject.0,
            req,
        )
        .await
    }

    /// What `secret.delete` would do to `name`, or to one `key` of it: the
    /// same two reads the delete makes before it takes the lock, and no
    /// delete. Grantable under the same rules as the delete, since it names
    /// the same file; it reveals no value, only path, kind, size and key names.
    pub(crate) async fn secret_delete_preflight_of(
        &self,
        inv: &Inventory,
        auth: Authorized<Project>,
        name: &str,
        key: Option<&EnvKey>,
    ) -> Result<SecretDeletePreflight, HlError> {
        auth.require("secret.delete_preflight")?;
        secret_delete_preflight(
            self.runner.as_ref(),
            inv,
            &self.cfg,
            auth.caller(),
            auth.subject.0,
            name,
            key,
        )
        .await
    }

    /// `secret.copy` from `from`'s project to `to`'s: both witnesses must
    /// authorize it, each for its own project.
    pub(crate) async fn secret_copy_of(
        &self,
        inv: &Inventory,
        from: Authorized<Project>,
        to: Authorized<Project>,
        req: CopyRequest<'_>,
    ) -> Result<hlctrl_core::files::secrets::SecretWritten, HlError> {
        from.require("secret.copy")?;
        to.require("secret.copy")?;
        note_pair(&from, &to);
        secret_copy_matched(
            self.runner.as_ref(),
            inv,
            &self.cfg,
            to.caller(),
            from.subject.0,
            to.subject.0,
            req,
        )
        .await
    }

    // ---- datasets ----------------------------------------------------------

    /// A recursive destroy of the authorized dataset (and its preflight)
    /// reaches every descendant, which the dataset's own authorization does
    /// not judge: it is refused while a `dataset` deny of the caller's names
    /// one beneath it. Only the call's `principal` is held to it.
    pub(crate) fn destroy_reach_gate(
        &self,
        principal: &Principal,
        op: &str,
        auth: &Authorized<ZfsDataset>,
    ) -> Result<(), HlError> {
        let name = auth.name.to_string();
        let beneath = match principal {
            Principal::Grant(g) => g.spec.denies_dataset_beneath(op, &auth.node, &name),
            Principal::Operator { .. } => {
                match principal::client_limit().filter(|_| principal.is_oauth_operator()) {
                    Some(principal::ClientLimit::Rules(rules)) => {
                        rules.denies_dataset_beneath(op, &auth.node, &name)
                    }
                    _ => false,
                }
            }
        };
        if beneath {
            return Err(self.refuse(
                op,
                json!({"type": "dataset", "node": auth.node, "dataset": name}),
                "denied by deny rule: a dataset beneath it is denied",
            ));
        }
        Ok(())
    }

    pub(crate) async fn dataset_preflight_of(
        &self,
        auth: &Authorized<ZfsDataset>,
    ) -> Result<hlctrl_core::fs::destroy::DestroyPreflight, HlError> {
        auth.require("dataset.destroy_preflight")?;
        Ok(auth.mgr.dataset_destroy_preflight(&auth.name).await?)
    }

    /// The snapshots of the authorized dataset, with their holds. With
    /// `recursive`, those of its descendants too, each kept only when
    /// `principal` may list snapshots on it: a grant never learns of a
    /// dataset it does not cover.
    pub(crate) async fn snapshot_list_of(
        &self,
        principal: &Principal,
        auth: &Authorized<ZfsDataset>,
        recursive: bool,
    ) -> Result<hlctrl_core::fs::snapshots::SnapshotListing, HlError> {
        auth.require("snapshot.list")?;
        auth.mgr
            .list_snapshots_with_holds(&auth.name, recursive, |d| {
                permits(principal, auth.op(), &dataset_of(&auth.node, d))
            })
            .await
    }

    /// What changed in the authorized dataset between two of its snapshots.
    /// The request's snapshots are resolved against that dataset's own
    /// listing, so a grant scoped to the dataset reads nothing outside it.
    /// A diff names the absolute paths that changed inside the dataset, which
    /// the dataset's authorization does not judge: an entry a deny rule
    /// covers by path is dropped and counted in `hidden`, as a file listing
    /// does. A project or root deny cannot be judged from a path string, so
    /// while one names the node the diff is refused (fail closed).
    pub(crate) async fn dataset_diff_of(
        &self,
        principal: &Principal,
        auth: &Authorized<ZfsDataset>,
        req: &hlctrl_core::fs::dataset_diff::DiffRequest,
    ) -> Result<hlctrl_core::fs::dataset_diff::DatasetDiff, HlError> {
        const OP: &str = "dataset.diff";
        auth.require(OP)?;
        let node = auth.node.clone();
        if project_scope_denied(principal, OP, &node) {
            return Err(self.refuse(
                OP,
                json!({"type": "node", "node": node}),
                "denied by deny rule",
            ));
        }
        let mut diff = auth.mgr.dataset_diff(&auth.name, req).await?;
        let denied = |path: &str| {
            denied_by_rule(
                principal,
                OP,
                &OpTarget::Path {
                    node: node.clone(),
                    project: None,
                    path: path.to_string(),
                    root: None,
                    rel_in_root: None,
                },
            )
        };
        let before = diff.entries.len();
        diff.entries
            .retain(|e| !denied(&e.path) && !e.new_path.as_deref().is_some_and(&denied));
        diff.hidden += (before - diff.entries.len()) as u64;
        Ok(diff)
    }

    pub(crate) async fn dataset_destroy_of(
        &self,
        auth: Authorized<ZfsDataset>,
        opts: &DestroyOptions,
        holder: Holder,
        observer: std::sync::Arc<dyn hlctrl_core::fs::observer::FsObserver>,
    ) -> Result<
        Result<hlctrl_core::fs::destroy::DestroyOutcome, hlctrl_core::fs::destroy::DestroyError>,
        HlError,
    > {
        auth.require("dataset.destroy")?;
        let ZfsDataset { name, mgr, .. } = auth.subject;
        let mgr = mgr.with_observer(observer).with_lock_holder(holder);
        Ok(mgr.destroy_dataset(&name, opts).await)
    }

    pub(crate) async fn dataset_create_of(
        &self,
        auth: &Authorized<NewZfsDataset>,
    ) -> Result<hlctrl_core::priv_client::proto::zfs_ops::ZfsCreateResult, HlError> {
        auth.require("dataset.create")?;
        auth.mgr.create_dataset(&auth.req).await
    }

    pub(crate) async fn dataset_set_of(
        &self,
        auth: &Authorized<ZfsDataset>,
        prop: SetProp,
        value: String,
    ) -> Result<hlctrl_core::priv_client::proto::zfs_ops::PropChangeResult, HlError> {
        auth.require("dataset.set")?;
        auth.mgr
            .set_property(&Dataset::from(auth.name.clone()), prop, value)
            .await
    }

    pub(crate) async fn dataset_inherit_of(
        &self,
        auth: &Authorized<ZfsDataset>,
        prop: SetProp,
    ) -> Result<hlctrl_core::priv_client::proto::zfs_ops::PropChangeResult, HlError> {
        auth.require("dataset.inherit")?;
        auth.mgr
            .inherit_property(&Dataset::from(auth.name.clone()), prop)
            .await
    }

    pub(crate) async fn dataset_share_of(
        &self,
        auth: &Authorized<ZfsDataset>,
    ) -> Result<hlctrl_core::priv_client::proto::zfs_ops::ZfsShareResult, HlError> {
        auth.require("dataset.share")?;
        auth.mgr
            .share_dataset(&Dataset::from(auth.name.clone()))
            .await
    }

    pub(crate) async fn sanoid_get_of(
        &self,
        auth: &Authorized<ZfsDataset>,
    ) -> Result<hlctrl_core::priv_client::proto::sanoid_ops::SanoidGetResult, HlError> {
        auth.require("sanoid.get")?;
        auth.mgr.sanoid_get(&Dataset::from(auth.name.clone())).await
    }

    pub(crate) async fn sanoid_set_of(
        &self,
        auth: &Authorized<ZfsDataset>,
        req: &hlctrl_core::fs::sanoid::SetRequest,
    ) -> Result<hlctrl_core::priv_client::proto::sanoid_ops::SanoidChangeResult, HlError> {
        auth.require("sanoid.set")?;
        // The request was parsed for the dataset the caller named; the
        // authorized dataset is the one the node listed for it. They are the
        // same name, and this holds the request to it.
        if req.params().dataset.name() != &auth.name {
            return Err(HlError::InvalidInput {
                message: "the request names a different dataset than the one authorized"
                    .to_string(),
            });
        }
        auth.mgr.sanoid_set(req).await
    }

    /// A grant's sanoid mutation may not change or drop a `recursive` or
    /// `process_children_only` the dataset's section already carries (those
    /// keys reach beyond the one name a grant covers). The section's keys
    /// come from a `sanoid.get` of the same file the mutation is compared
    /// against: it acts only when the file's sha256 is `expected_sha256`, so
    /// what was checked is what is changed. A differing sha256 is left for the
    /// helper's own `stale_read`. Not a grant: nothing to check.
    pub(crate) async fn grant_sanoid_guard(
        &self,
        principal: &Principal,
        op: &'static str,
        auth: &Authorized<ZfsDataset>,
        expected_sha256: &str,
    ) -> Result<(), HlError> {
        if !matches!(principal, Principal::Grant(_)) {
            return Ok(());
        }
        let dataset = Dataset::from(auth.name.clone());
        let file = auth.mgr.sanoid_get(&dataset).await?;
        if file.sha256.to_string() != expected_sha256 {
            return Ok(());
        }
        let why = if op == "sanoid.remove" {
            hlctrl_core::fs::sanoid::grant_remove_violation(&file.sections, &dataset)
        } else {
            hlctrl_core::fs::sanoid::grant_set_violation(&file.sections, &dataset)
        };
        match why {
            Some(why) => Err(self.refuse(
                op,
                json!({"type": "dataset", "dataset": dataset.to_string()}),
                why,
            )),
            None => Ok(()),
        }
    }

    pub(crate) async fn sanoid_remove_of(
        &self,
        auth: &Authorized<ZfsDataset>,
        expected_sha256: &str,
    ) -> Result<hlctrl_core::priv_client::proto::sanoid_ops::SanoidChangeResult, HlError> {
        auth.require("sanoid.remove")?;
        auth.mgr
            .sanoid_remove(&Dataset::from(auth.name.clone()), expected_sha256)
            .await
    }

    /// The changelog entry of a sanoid change, with the section before and
    /// after; none when the request changed nothing. `changelog` is the
    /// call's argument ([`HomelabServer::log_change`]).
    pub(crate) async fn sanoid_changelog(
        &self,
        op: &str,
        auth: &Authorized<ZfsDataset>,
        dataset: &Dataset,
        change: &hlctrl_core::priv_client::proto::sanoid_ops::SanoidChangeResult,
        reason: Option<&str>,
        changelog: Option<bool>,
    ) -> serde_json::Value {
        if !change.changed {
            return serde_json::json!({"logged": false, "reason": "unchanged"});
        }
        let subject = hlctrl_core::fs::sanoid::changelog_subject(dataset, change);
        self.log_change(
            crate::PolicyKey::global(op),
            "zfs",
            op,
            &auth.node,
            &subject,
            &reason.map(str::to_string),
            changelog,
        )
        .await
    }

    pub(crate) async fn dataset_rollback_of(
        &self,
        auth: &Authorized<ZfsSnapshot>,
        destroy_later: bool,
    ) -> Result<hlctrl_core::priv_client::proto::zfs_ops::ZfsRollbackResult, HlError> {
        auth.require("dataset.rollback")?;
        auth.mgr.rollback_to(&auth.snapshot, destroy_later).await
    }

    pub(crate) async fn snapshot_create_of(
        &self,
        auth: &Authorized<ZfsDataset>,
        slug: &hlctrl_core::priv_client::proto::types::PreOpSlug,
        hold: Option<&HoldTag>,
        ttl: Option<&hlctrl_core::priv_client::proto::zfs_ops::SnapshotTtl>,
    ) -> Result<hlctrl_core::priv_client::proto::zfs_ops::ZfsSnapshotResult, HlError> {
        auth.require("snapshot.create")?;
        // The pool-root refusal is `create_snapshot`'s own, so it comes after
        // authorization: a grant never learns of a pool it does not cover
        // from it.
        auth.mgr
            .create_snapshot(&Dataset::from(auth.name.clone()), slug, hold, ttl)
            .await
    }

    pub(crate) async fn snapshot_hold_of(
        &self,
        auth: &Authorized<ZfsSnapshot>,
        tag: &HoldTag,
    ) -> Result<SnapshotName, HlError> {
        auth.require("snapshot.hold")?;
        auth.mgr.hold_snapshot(&auth.snapshot, tag).await
    }

    pub(crate) async fn snapshot_release_of(
        &self,
        auth: &Authorized<ZfsSnapshot>,
        tag: &HoldTag,
    ) -> Result<SnapshotName, HlError> {
        auth.require("snapshot.release")?;
        auth.mgr.release_hold(&auth.snapshot, tag).await
    }

    pub(crate) async fn snapshot_destroy_of(
        &self,
        auth: &Authorized<ZfsSnapshot>,
    ) -> Result<PostState, HlError> {
        auth.require("snapshot.destroy")?;
        auth.mgr.destroy_snapshot_and_verify(&auth.snapshot).await
    }

    // ---- btrfs subvolumes ---------------------------------------------------

    pub(crate) async fn btrfs_create_of(
        &self,
        auth: &Authorized<BtrfsSubvolume>,
    ) -> Result<hlctrl_core::fs::btrfs_mutate::SubvolumeCreated, HlError> {
        auth.require("dataset.create")?;
        auth.mgr.create_subvolume(&auth.path).await
    }

    pub(crate) async fn btrfs_preflight_of(
        &self,
        auth: &Authorized<BtrfsSubvolume>,
    ) -> Result<hlctrl_core::fs::btrfs_mutate::SubvolumePreflight, HlError> {
        auth.require("dataset.destroy_preflight")?;
        auth.mgr.destroy_preflight(&auth.path).await
    }

    pub(crate) async fn btrfs_destroy_of(
        &self,
        auth: &Authorized<BtrfsSubvolume>,
        accept_uninspected: bool,
    ) -> Result<hlctrl_core::fs::btrfs_mutate::SubvolumeDestroyed, HlError> {
        auth.require("dataset.destroy")?;
        auth.mgr
            .destroy_subvolume(&auth.path, accept_uninspected)
            .await
    }

    pub(crate) async fn btrfs_snapshot_list_of(
        &self,
        auth: &Authorized<BtrfsSubvolume>,
    ) -> Result<hlctrl_core::fs::btrfs_mutate::SnapshotListing, HlError> {
        auth.require("snapshot.list")?;
        auth.mgr.list_snapshots(&auth.path).await
    }

    pub(crate) async fn btrfs_snapshot_create_of(
        &self,
        auth: &Authorized<BtrfsSubvolume>,
        slug: &hlctrl_core::priv_client::proto::types::PreOpSlug,
    ) -> Result<String, HlError> {
        auth.require("snapshot.create")?;
        auth.mgr.create_snapshot(&auth.path, slug).await
    }

    pub(crate) async fn btrfs_snapshot_destroy_of(
        &self,
        auth: &Authorized<BtrfsSnapshot>,
    ) -> Result<(u64, PostState), HlError> {
        auth.require("snapshot.destroy")?;
        auth.mgr.destroy_snapshot_and_verify(&auth.snapshot).await
    }

    // ---- node operations ---------------------------------------------------

    pub(crate) async fn docker_image_ls_on(
        &self,
        auth: &Authorized<Node>,
    ) -> Result<Vec<hlctrl_core::priv_client::proto::docker_ops::ImageRow>, HlError> {
        auth.require("docker.image_ls")?;
        let inv = self.load_inventory().await?;
        node_ops::docker_image_ls(self.runner.as_ref(), &inv, &self.cfg.deploy_user, &auth.0).await
    }

    /// `node.dataset_for_path` on the authorized node: the dataset that owns
    /// `path`, judged as the principal's role would read the path.
    pub(crate) async fn dataset_for_path_on(
        &self,
        principal: &Principal,
        auth: &Authorized<Node>,
        path: &str,
    ) -> Result<hlctrl_core::fs::dataset_owner::DatasetOwner, HlError> {
        auth.require("node.dataset_for_path")?;
        // The call is authorized on the node, not on the path; a deny rule on
        // a path still refuses naming it.
        if self.path_denied(principal, auth.op(), &auth.0, path) {
            return Err(self.refuse(
                auth.op(),
                json!({"type": "path", "node": auth.0, "path": path}),
                "denied by deny rule",
            ));
        }
        let inv = self.load_inventory().await?;
        let owner = hlctrl_core::fs::dataset_owner::dataset_for_path(
            std::sync::Arc::clone(&self.runner),
            &inv,
            &self.cfg,
            auth.caller(),
            &auth.0,
            path,
        )
        .await?;
        // The answer names the owning dataset: one a deny rule covers is
        // refused, as the other dataset reads refuse it (and the refusal does
        // not name the dataset).
        if let Some(dataset) = owner.dataset.as_deref()
            && denied_by_rule(principal, auth.op(), &dataset_of(&auth.0, dataset))
        {
            return Err(self.refuse(
                auth.op(),
                json!({"type": "path", "node": auth.0, "path": path}),
                "denied by deny rule",
            ));
        }
        Ok(owner)
    }

    pub(crate) async fn docker_df_on(
        &self,
        auth: &Authorized<Node>,
    ) -> Result<hlctrl_core::priv_client::proto::docker_ops::DfResult, HlError> {
        auth.require("docker.df")?;
        let inv = self.load_inventory().await?;
        node_ops::docker_df(self.runner.as_ref(), &inv, &self.cfg.deploy_user, &auth.0).await
    }

    /// `system.stats` on the authorized node, asked in the caller's role: the
    /// helper withholds the process list from a tenant. What its k3s runs is
    /// added for a `principal` that may look at it: a client restricted to
    /// rules acts as the admin and still may not.
    pub(crate) async fn node_stats_on(
        &self,
        principal: &Principal,
        auth: &Authorized<Node>,
        window_seconds: Option<u32>,
        top: Option<u32>,
    ) -> Result<kube::NodeStats, HlError> {
        auth.require("node.stats")?;
        let inv = self.load_inventory().await?;
        let system = node_ops::node_stats(
            self.runner.as_ref(),
            &inv,
            &self.cfg.deploy_user,
            &auth.0,
            window_seconds,
            top,
            auth.caller(),
        )
        .await?;
        let scope = crate::k3s::scope(principal, auth.op());
        let runner = self.runner.as_ref();
        Ok(kube::with_stats(runner, &inv, &self.cfg, &scope, &auth.0, system).await)
    }

    pub(crate) async fn docker_image_prune_on(
        &self,
        auth: &Authorized<Node>,
        mode: hlctrl_core::priv_client::proto::docker_ops::PruneMode,
    ) -> Result<hlctrl_core::priv_client::proto::docker_ops::ImagePruneResult, HlError> {
        auth.require("docker.image_prune")?;
        let inv = self.load_inventory().await?;
        node_ops::docker_image_prune(
            self.runner.as_ref(),
            &inv,
            &self.cfg.deploy_user,
            &auth.0,
            mode,
        )
        .await
    }

    /// `docker.volume_ls` on the authorized node. The operator's: the op is
    /// ungrantable, so the helper is asked as the admin.
    pub(crate) async fn docker_volume_ls_on(
        &self,
        auth: &Authorized<Node>,
        include_size: bool,
        filter: &node_ops::VolumeFilter,
    ) -> Result<hlctrl_core::priv_client::proto::docker_ops::VolumeLsResult, HlError> {
        auth.require("docker.volume_ls")?;
        let inv = self.load_inventory().await?;
        node_ops::docker_volume_ls(
            self.runner.as_ref(),
            &inv,
            &self.cfg.deploy_user,
            &auth.0,
            hlctrl_core::caller::CallerRole::Admin,
            include_size,
            filter,
        )
        .await
    }

    /// `docker.volume_remove` on the authorized node. The operator's: the
    /// op is ungrantable, so the helper is asked as the admin.
    pub(crate) async fn docker_volume_remove_on(
        &self,
        auth: &Authorized<Node>,
        name: &str,
        expect_project: Option<&str>,
    ) -> Result<node_ops::VolumeRemoval, HlError> {
        auth.require("docker.volume_remove")?;
        let inv = self.load_inventory().await?;
        node_ops::docker_volume_remove(
            self.runner.as_ref(),
            &inv,
            &self.cfg.deploy_user,
            &auth.0,
            hlctrl_core::caller::CallerRole::Admin,
            name,
            expect_project,
        )
        .await
    }

    /// What `docker.volume_remove` on the authorized node would do: the
    /// node's own volume listing, and no removal. The operator's, like the
    /// removal — and like it, the helper is asked as the admin.
    pub(crate) async fn docker_volume_remove_preflight_on(
        &self,
        auth: &Authorized<Node>,
        name: &str,
        expect_project: Option<&str>,
    ) -> Result<node_ops::VolumeRemovePreflight, HlError> {
        auth.require("docker.volume_remove_preflight")?;
        let inv = self.load_inventory().await?;
        node_ops::docker_volume_remove_preflight(
            self.runner.as_ref(),
            &inv,
            &self.cfg.deploy_user,
            &auth.0,
            hlctrl_core::caller::CallerRole::Admin,
            name,
            expect_project,
        )
        .await
    }

    /// `helper.update` on the authorized node, waiting (up to `opts`) for a
    /// started update to finish. Holds no lock while it waits.
    pub(crate) async fn helper_update_on(
        &self,
        auth: &Authorized<Node>,
        target: &hlctrl_core::priv_client::proto::ops::HelperVersion,
        opts: &hlctrl_core::helper_update::UpdateOpts,
    ) -> Result<hlctrl_core::helper_update::NodeUpdate, HlError> {
        auth.require("helper.update")?;
        let inv = self.load_inventory().await?;
        node_ops::helper_update(
            self.runner.as_ref(),
            &inv,
            &self.cfg.deploy_user,
            &auth.0,
            target,
            opts,
        )
        .await
    }

    pub(crate) async fn helper_status_on(
        &self,
        auth: &Authorized<Node>,
        client_version: &hlctrl_core::priv_client::proto::ops::HelperVersion,
    ) -> Result<node_ops::HelperStatus, HlError> {
        auth.require("helper.status")?;
        let inv = self.load_inventory().await?;
        node_ops::helper_status(
            self.runner.as_ref(),
            &inv,
            &self.cfg.deploy_user,
            &auth.0,
            client_version,
        )
        .await
    }

    pub(crate) async fn lock_status_on(
        &self,
        auth: &Authorized<Node>,
        filter: Option<Vec<hlctrl_core::priv_client::proto::ops::LockRef>>,
    ) -> Result<Vec<node_ops::HeldLock>, HlError> {
        auth.require("lock.status")?;
        let inv = self.load_inventory().await?;
        node_ops::lock_status(
            self.runner.as_ref(),
            &inv,
            &self.cfg.deploy_user,
            &auth.0,
            filter,
        )
        .await
    }

    // ---- the changelog -----------------------------------------------------

    pub(crate) async fn changelog_list_of(
        &self,
        auth: &Authorized<Global>,
        filter: &ChangelogFilter,
    ) -> Result<hlctrl_core::types::ChangelogListResult, HlError> {
        auth.require("changelog.list")?;
        let _guard = self.state_guard.read().await;
        changelog_list(&self.cfg, filter)
    }

    pub(crate) async fn changelog_show_of(
        &self,
        auth: &Authorized<Global>,
        file: &str,
    ) -> Result<String, HlError> {
        auth.require("changelog.show")?;
        let _guard = self.state_guard.read().await;
        changelog_show(&self.cfg, file)
    }

    // ---- the service-usage rules -------------------------------------------

    /// The usage rules, and in section `standards` the live per-node
    /// `gw_priority` table when the standards are on: read by the server
    /// itself (`docker.networks` as the admin). A tenant is shown only the
    /// networks that expect a value.
    pub(crate) async fn usage_of(
        &self,
        auth: &Authorized<Global>,
        section: Option<&str>,
    ) -> Result<hlctrl_core::usage::UsageDoc, HlError> {
        auth.require("usage.read")?;
        let doc = hlctrl_core::usage::usage(section)?;
        let policy = self.policy.current();
        let Some(cfg) = policy.standards().filter(|c| c.enabled) else {
            return Ok(doc);
        };
        if !hlctrl_core::usage::shows_gw_section(&doc) {
            return Ok(doc);
        }
        let inv = self.load_inventory().await?;
        let tenant = matches!(auth.caller(), CallerRole::Tenant(_));
        let tables = hlctrl_core::standards::drift::gw_tables(
            self.runner.as_ref(),
            &inv,
            &self.cfg.deploy_user,
            cfg,
            tenant,
        )
        .await;
        Ok(hlctrl_core::usage::with_gw_tables(doc, tables))
    }

    pub(crate) async fn changelog_add_of(
        &self,
        auth: &Authorized<Global>,
        params: ChangelogAddParams,
    ) -> Result<hlctrl_core::types::ChangelogAddResult, HlError> {
        auth.require("changelog.add")?;
        // WRITE guard: the landing path does not mutate the local checkout
        // (the commit is built out of tree), but the guard still serialises
        // its `git fetch` against the webhook's `git pull`.
        let _guard = self.state_guard.write().await;
        let inv = Inventory::load(&self.cfg.inventory_path())?;
        let git = self.state_git();
        changelog_add(&self.cfg, &inv, &git, params).await
    }
}

// ---------------------------------------------------------------------------
// Infrastructure issues: the Gitea client, behind the witness
// ---------------------------------------------------------------------------

/// The shared Gitea client ([`hlctrl_core::infra_issue::InfraIssues`], which
/// takes no witness because the CLI uses it too) as the server holds it: the
/// only way to file or search through it is [`Self::file`] or
/// [`Self::search`], each of which takes the [`Authorized<Global>`] of its own
/// op. The inner client is private to this module, so a handler has no way
/// to reach an unauthorized call.
pub(crate) struct GatedInfraIssues(hlctrl_core::infra_issue::InfraIssues);

impl GatedInfraIssues {
    pub(crate) fn new(inner: hlctrl_core::infra_issue::InfraIssues) -> Self {
        Self(inner)
    }

    /// Validate a filing request; nothing is sent, so it needs no witness.
    pub(crate) fn check_file(
        &self,
        p: &hlctrl_core::infra_issue::InfraIssueFileParams,
    ) -> Result<hlctrl_core::infra_issue::FileDraft, hlctrl_core::infra_issue::InfraError> {
        self.0.check_file(p)
    }

    /// File `issue`, for the caller `auth` authorizes for `issue.infra_file`.
    pub(crate) async fn file(
        &self,
        auth: &Authorized<Global>,
        issue: hlctrl_core::infra_issue::NewIssue,
    ) -> Result<Value, hlctrl_core::infra_issue::InfraError> {
        auth.require(crate::infra_issue::FILE_OP)?;
        self.0.file_issue(issue).await
    }

    /// Search, for the caller `auth` authorizes for `issue.infra_search`.
    pub(crate) async fn search(
        &self,
        auth: &Authorized<Global>,
        p: &hlctrl_core::infra_issue::InfraIssueSearchParams,
    ) -> Result<Value, hlctrl_core::infra_issue::InfraError> {
        auth.require(crate::infra_issue::SEARCH_OP)?;
        self.0.search_issues(p).await
    }
}

// ---------------------------------------------------------------------------
// The changelog search: the wiki client, behind the witness
// ---------------------------------------------------------------------------

/// The op of `homelab_changelog_search`.
pub(crate) const CHANGELOG_SEARCH_OP: &str = "changelog.search";

/// The shared wiki client ([`hlctrl_core::changelog::search::WikiSearch`],
/// which takes no witness because the CLI uses it too) as the server holds
/// it: the only way to search through it is
/// [`HomelabServer::changelog_search_of`], which takes the
/// [`Authorized<Global>`] of `changelog.search`. The inner client is private
/// to this module.
pub(crate) struct GatedWikiSearch(hlctrl_core::changelog::search::WikiSearch);

/// Whether the wiki is configured. Without it the search is answered by the
/// keyword fallback (`not_configured`).
#[derive(Clone)]
pub(crate) enum WikiSlot {
    On(Arc<GatedWikiSearch>),
    Off,
}

impl WikiSlot {
    pub(crate) fn on(inner: hlctrl_core::changelog::search::WikiSearch) -> Self {
        Self::On(Arc::new(GatedWikiSearch(inner)))
    }
}

impl HomelabServer {
    /// Search the changelog through the wiki, for the caller `auth`
    /// authorizes for `changelog.search`. Holds the state read guard only
    /// while the local entries the hits resolve against are read; it is
    /// released before the wiki is called, so a slow wiki never queues state
    /// writers (and the readers behind them).
    pub(crate) async fn changelog_search_of(
        &self,
        auth: &Authorized<Global>,
        filter: &hlctrl_core::changelog::search::ChangelogSearchFilter,
    ) -> Result<hlctrl_core::types::ChangelogSearchResult, HlError> {
        auth.require(CHANGELOG_SEARCH_OP)?;
        let wiki = match &self.wiki {
            WikiSlot::On(w) => w,
            WikiSlot::Off => {
                // No wiki to ask: the keyword fallback is the whole answer.
                let _guard = self.state_guard.read().await;
                return hlctrl_core::changelog::search::keyword_search(
                    &self.cfg,
                    filter,
                    hlctrl_core::types::DegradedReason::NotConfigured,
                );
            }
        };
        // Every entry, not a page of them: a wiki hit may be any of them.
        let local = {
            let _guard = self.state_guard.read().await;
            changelog_list(&self.cfg, &ChangelogFilter::default())?
        };
        match wiki.0.search_with_entries(filter, &local.entries).await {
            Err(e) => match hlctrl_core::changelog::search::degrade_reason(&e) {
                Some(reason) => {
                    tracing::warn!(
                        error = %e,
                        "changelog search: wiki failed, answering from the keyword fallback"
                    );
                    // The wiki call is over: take the read guard again for
                    // the local entries and their bodies.
                    let _guard = self.state_guard.read().await;
                    hlctrl_core::changelog::search::keyword_search(&self.cfg, filter, reason)
                }
                None => Err(e),
            },
            ok => ok,
        }
    }

    /// Whether a wiki is configured (`HOMELAB_MCP_WIKI_URL` and its token).
    pub(crate) fn wiki_configured(&self) -> bool {
        matches!(self.wiki, WikiSlot::On(_))
    }

    /// Rank the proposal index's documents (`proposals/`) through the wiki
    /// for `words`, for the caller `auth` authorizes for `proposal.search`:
    /// the wiki's files, best first, from at most `chunks` chunk rows.
    /// `None` when no wiki is configured. Holds no guard or store lock while
    /// the wiki is asked. The hits are a ranking only: the caller resolves
    /// each against its own records.
    pub(crate) async fn proposal_wiki_rank(
        &self,
        auth: &Authorized<Global>,
        words: &str,
        chunks: usize,
    ) -> Option<Result<Vec<hlctrl_core::changelog::search::PathHit>, HlError>> {
        if let Err(e) = auth.require(crate::proposals::tools::SEARCH_OP) {
            return Some(Err(e));
        }
        match &self.wiki {
            WikiSlot::On(w) => Some(
                w.0.search_paths(hlctrl_core::proposal_index::PATH_PREFIX, words, chunks)
                    .await,
            ),
            WikiSlot::Off => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Loki: the log store, behind the witness
// ---------------------------------------------------------------------------

/// The op of a container's logs, from `docker.logs` or Loki.
pub(crate) const LOGS_OP: &str = "logs.read";
/// The op of a node's host journal, from Loki.
pub(crate) const HOST_LOGS_OP: &str = "logs.host_read";

/// The shared Loki client ([`hlctrl_core::loki::Loki`], which takes no
/// witness because the CLI uses it too) as the server holds it. The client
/// is reached only through [`Self::container`], [`Self::pod`] and [`Self::host`], each of
/// which takes the witness of its own op on the subject the query names;
/// all are private to this module, whose read wrappers
/// ([`HomelabServer::read_logs`], [`HomelabServer::read_pod_logs`],
/// [`HomelabServer::read_node_logs`]) are a
/// handler's only way to a Loki query.
pub(crate) struct GatedLoki(hlctrl_core::loki::Loki);

impl GatedLoki {
    pub(crate) fn new(inner: hlctrl_core::loki::Loki) -> Self {
        Self(inner)
    }

    /// The client, for a container read `auth` authorizes for
    /// [`LOGS_OP`]: the selector is built from the container it carries.
    fn container(&self, auth: &Authorized<Container>) -> Result<&hlctrl_core::loki::Loki, HlError> {
        auth.require(LOGS_OP)?;
        Ok(&self.0)
    }

    /// The client, for a read of the k3s container `auth` authorizes for
    /// [`LOGS_OP`]: the selector is built from the container it carries.
    fn pod(&self, auth: &Authorized<Pod>) -> Result<&hlctrl_core::loki::Loki, HlError> {
        auth.require(LOGS_OP)?;
        Ok(&self.0)
    }

    /// The client, for the host read `plan` of the node `auth` authorizes
    /// for [`HOST_LOGS_OP`]; a plan naming another node is refused.
    fn host(
        &self,
        auth: &Authorized<Node>,
        plan: &HostLogs,
    ) -> Result<&hlctrl_core::loki::Loki, HlError> {
        auth.require(HOST_LOGS_OP)?;
        if auth.0 != plan.node() {
            return Err(HlError::denied(format!(
                "internal: an authorization for node {:?} cannot read the logs of node {:?}",
                auth.0,
                plan.node()
            )));
        }
        Ok(&self.0)
    }
}

/// The Loki client in force, as the `loki` section of `server.yaml` makes
/// it: swapped whole when a reload puts in force a policy whose section
/// differs ([`crate::policy::SharedPolicy::attach_loki`]). A call takes one
/// snapshot ([`Self::current`]) and uses it for its whole run, so a swap
/// never waits on a running read and a read never sees two clients. The
/// client is still reached only through [`GatedLoki`], with the witness.
///
/// A change is made in two steps: [`Self::prepare`] builds the new client
/// with no lock held (fallible), and [`Self::commit`] swaps it in under the
/// write lock (infallible, a store). The policy holder runs both, with the
/// policy swap between them, under its one reload lock: the client follows
/// the policy, one store after the other.
///
/// The token is read once at startup and kept here; a change to it (or to
/// its file) takes a restart. The URL follows the state repo.
#[derive(Clone)]
pub(crate) struct LiveLoki {
    state: Arc<std::sync::RwLock<LiveState>>,
    token: Option<hlctrl_core::loki::LokiToken>,
    cfg: Arc<hlctrl_core::config::Config>,
    /// Run by [`Self::prepare`] before it builds a client: a test makes a
    /// build fail or wait with it.
    #[cfg(test)]
    build_hook: Option<BuildHook>,
}

/// A test's hook into [`LiveLoki::prepare`]: an error fails the build.
#[cfg(test)]
pub(crate) type BuildHook = Arc<
    dyn Fn(&hlctrl_core::loki::LokiSection) -> Result<(), hlctrl_core::loki::ConfigError>
        + Send
        + Sync,
>;

impl std::fmt::Debug for LiveLoki {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("LiveLoki")
            .field("section", &state.section)
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}

struct LiveState {
    /// The section the client was built from; `None` with no client.
    section: Option<hlctrl_core::loki::LokiSection>,
    client: Option<Arc<GatedLoki>>,
    /// Whether any section was committed yet (the first commit always logs).
    applied: bool,
}

/// What [`LiveLoki::prepare`] made, for [`LiveLoki::commit`] to swap in.
pub(crate) enum PreparedLoki {
    /// The section is the one in force: nothing to swap.
    Unchanged,
    /// No section: Loki is to be disabled.
    Disable,
    /// A client built for `section`.
    Enable {
        section: hlctrl_core::loki::LokiSection,
        client: Arc<GatedLoki>,
    },
}

/// What [`LiveLoki::commit`] did, for its log line and its tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LokiChange {
    /// The section is the one in force: nothing was rebuilt.
    Unchanged,
    /// Loki is now read at this `host:port`.
    Enabled(String),
    /// The URL changed; Loki is now read at this `host:port`.
    Moved(String),
    /// No section: Loki is not configured.
    Disabled,
}

impl LiveLoki {
    /// No client yet: the first [`Self::commit`] puts one in force, built by
    /// [`Self::prepare`] from `token` and `cfg`'s timeout.
    pub(crate) fn new(
        cfg: Arc<hlctrl_core::config::Config>,
        token: Option<hlctrl_core::loki::LokiToken>,
    ) -> Self {
        Self {
            state: Arc::new(std::sync::RwLock::new(LiveState {
                section: None,
                client: None,
                applied: false,
            })),
            token,
            cfg,
            #[cfg(test)]
            build_hook: None,
        }
    }

    /// This holder with `hook` run before every client build.
    #[cfg(test)]
    pub(crate) fn with_build_hook(mut self, hook: BuildHook) -> Self {
        self.build_hook = Some(hook);
        self
    }

    /// A holder fixed on `loki`, for tests that need no `server.yaml`.
    #[cfg(test)]
    pub(crate) fn fixed(loki: Option<hlctrl_core::loki::Loki>) -> Self {
        let this = Self::new(
            Arc::new(hlctrl_core::config::Config::with_state_root("/tmp/state")),
            None,
        );
        {
            let mut s = this.state.write().unwrap();
            s.client = loki.map(|l| Arc::new(GatedLoki::new(l)));
            s.applied = true;
        }
        this
    }

    /// The client in force now (`None`: Loki is not configured).
    pub(crate) fn current(&self) -> Option<Arc<GatedLoki>> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .client
            .clone()
    }

    /// The section the client in force was built from.
    #[cfg(test)]
    pub(crate) fn section(&self) -> Option<hlctrl_core::loki::LokiSection> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .section
            .clone()
    }

    /// Make what `section` needs, holding no lock while a client is built:
    /// [`PreparedLoki::Unchanged`] for the section in force, a new client
    /// for a different one. Nothing is put in force.
    ///
    /// # Errors
    ///
    /// [`hlctrl_core::loki::ConfigError`] when the client cannot be built;
    /// the caller then puts nothing in force.
    pub(crate) fn prepare(
        &self,
        section: Option<&hlctrl_core::loki::LokiSection>,
    ) -> Result<PreparedLoki, hlctrl_core::loki::ConfigError> {
        use hlctrl_core::loki::{Loki, Setup};
        {
            let state = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.applied && state.section.as_ref() == section {
                return Ok(PreparedLoki::Unchanged);
            }
        }
        let Some(s) = section else {
            return Ok(PreparedLoki::Disable);
        };
        #[cfg(test)]
        if let Some(hook) = &self.build_hook {
            hook(s)?;
        }
        Ok(
            match Loki::from_settings(&self.cfg, Some(s), self.token.as_ref())? {
                Setup::Enabled(loki) => PreparedLoki::Enable {
                    section: s.clone(),
                    client: Arc::new(GatedLoki::new(loki)),
                },
                Setup::Disabled => PreparedLoki::Disable,
            },
        )
    }

    /// Put `prepared` in force: one store under the write lock. Logs the
    /// change at `info`, naming `host:port` only: the URL holds no
    /// credentials by [`hlctrl_core::loki::LokiSection`]'s rules, and the
    /// token is never logged.
    pub(crate) fn commit(&self, prepared: PreparedLoki) -> LokiChange {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let change = match prepared {
            PreparedLoki::Unchanged => return LokiChange::Unchanged,
            PreparedLoki::Disable => {
                state.client = None;
                state.section = None;
                LokiChange::Disabled
            }
            PreparedLoki::Enable { section, client } => {
                let at = section.host_port();
                let change = if state.client.is_some() {
                    LokiChange::Moved(at)
                } else {
                    LokiChange::Enabled(at)
                };
                state.client = Some(client);
                state.section = Some(section);
                change
            }
        };
        state.applied = true;
        drop(state);
        match &change {
            LokiChange::Disabled => tracing::info!(
                "Loki not configured (no `loki.url` in server.yaml): homelab_logs reads \
                 docker.logs; a call that needs Loki is loki_unavailable"
            ),
            LokiChange::Moved(at) => {
                tracing::info!(loki = %at, "Loki URL changed: homelab_logs reads it now");
            }
            LokiChange::Enabled(at) => tracing::info!(
                loki = %at,
                "Loki enabled: homelab_logs reads container history and host journals"
            ),
            LokiChange::Unchanged => {}
        }
        change
    }

    /// [`Self::prepare`] then [`Self::commit`], for tests of the holder
    /// alone.
    #[cfg(test)]
    pub(crate) fn apply(
        &self,
        section: Option<&hlctrl_core::loki::LokiSection>,
    ) -> Result<LokiChange, hlctrl_core::loki::ConfigError> {
        Ok(self.commit(self.prepare(section)?))
    }
}

// ---------------------------------------------------------------------------
// Listing: every list tool's items, through its gate
// ---------------------------------------------------------------------------

impl HomelabServer {
    /// `homelab_which`: the containers matching `service` that the gate
    /// keeps. A grant names a node it has a `service.which` rule on, or is
    /// refused; it is asked of those nodes only.
    pub(crate) async fn which_listed(
        &self,
        gate: &ListGate,
        service: &str,
        node: Option<&str>,
    ) -> Result<hlctrl_core::types::WhichResult, HlError> {
        let principal = gate.principal();
        let named = json!({"type": "service", "service": service, "node": node});
        let scope = self.list_scope(gate, node, &named)?;
        let inv = self.load_inventory().await?;
        let k3s = crate::k3s::scope(principal, gate.op);
        let found = if k3s == kube::Scope::Admin {
            kube::which(self.runner.as_ref(), &inv, &self.cfg, &k3s, service, node).await
        } else {
            discovery::which_scoped(
                self.runner.as_ref(),
                &inv,
                &self.cfg,
                service,
                node,
                principal.name_match(),
                &|n| scope.as_ref().is_none_or(|s| s.contains(n)),
            )
            .await
        };
        let mut found = self.conceal(principal, gate.op, &named, found)?;
        self.fill_roots(principal, gate.op, &inv, &mut found.matches, true)
            .await?;
        found.matches.retain(|m| gate.keep(&container_of(m)));
        // A tenant's namespaces, beside the Docker search its own rules bound.
        if k3s != kube::Scope::Admin {
            kube::add_which(
                self.runner.as_ref(),
                &inv,
                &self.cfg,
                &k3s,
                service,
                node,
                &mut found,
            )
            .await;
            found.kubernetes.retain(|m| {
                gate.keep(&OpTarget::Namespace {
                    node: m.node.clone(),
                    namespace: m.workload.namespace.clone(),
                    object: format!("{} {}", m.workload.kind, m.workload.name),
                })
            });
        }
        // A skipped node is reported only to a caller that may see the node:
        // the same scope the search was confined to.
        found
            .skipped
            .retain(|s| scope.as_ref().is_none_or(|nodes| nodes.contains(&s.node)));
        Ok(found)
    }

    /// `homelab_service_list`: the services of the project `auth` names,
    /// read as its caller. A grant is shown only the `next` calls of tools
    /// it may call.
    pub(crate) async fn service_list(
        &self,
        principal: &Principal,
        inv: &Inventory,
        auth: &Authorized<Project>,
    ) -> Result<Value, HlError> {
        let m = auth.project();
        let list = self
            .explore(inv, auth.caller())
            .service_list(&m.node, &m.project)
            .await?;
        let mut v = serde_json::to_value(list).unwrap_or_default();
        keep_next(principal, &mut v);
        Ok(v)
    }

    /// The explore reads for `caller`.
    fn explore<'a>(
        &'a self,
        inv: &'a Inventory,
        caller: CallerRole,
    ) -> hlctrl_core::explore::Explore<'a> {
        hlctrl_core::explore::Explore {
            runner: Arc::clone(&self.runner),
            inv,
            cfg: &self.cfg,
            caller,
            kubernetes: kube::Scope::Tenant(BTreeMap::new()),
        }
    }

    /// `homelab_which`'s detailed part over `found` (the matches the gate
    /// kept): each project in detail when `detail` says so, or by default
    /// when the matches are one project on one node
    /// ([`hlctrl_core::explore::detail_default`]). A grant gets the detail of
    /// a project only when it may see the whole project; the `next` calls
    /// it is shown are those of tools it may call.
    pub(crate) async fn which_detailed(
        &self,
        gate: &ListGate,
        found: hlctrl_core::types::WhichResult,
        detail: Option<bool>,
    ) -> Result<Value, HlError> {
        use hlctrl_core::explore::{WhichDetail, WhichReply, detail_default};
        let principal = gate.principal();
        let want = detail.unwrap_or_else(|| detail_default(&found.matches));
        let mut out = WhichDetail::default();
        if want {
            let inv = self.load_inventory().await?;
            let (covered, partial): (Vec<ServiceMatch>, Vec<ServiceMatch>) = found
                .matches
                .iter()
                .cloned()
                .partition(|m| permits(principal, gate.op, &project_of(m)));
            out = self
                .explore(&inv, principal.caller_role())
                .which_detail(&covered)
                .await;
            let mut seen = BTreeSet::new();
            for m in partial {
                if seen.insert((m.node.clone(), m.project.clone())) {
                    out.detail_errors.push(json!({
                        "node": m.node,
                        "project": m.project,
                        "error": {"error": "forbidden_by_grant",
                                  "message": "the grant does not cover the whole project"},
                    }));
                }
            }
        }
        let mut v = serde_json::to_value(WhichReply {
            which: found,
            detail: out,
        })
        .unwrap_or_else(|_| json!({}));
        keep_next(principal, &mut v);
        Ok(v)
    }

    /// `homelab_which` with an absolute path: what the path is on `node` (or
    /// every node the caller may ask). A grant classifies only within the
    /// projects it covers on each node; anything else is `none`, unasked.
    pub(crate) async fn which_path_listed(
        &self,
        gate: &ListGate,
        path: &str,
        node: Option<&str>,
    ) -> Result<Value, HlError> {
        let principal = gate.principal();
        let named = json!({"type": "path", "path": path, "node": node});
        let scope = self.list_scope(gate, node, &named)?;
        let inv = self.load_inventory().await?;
        let names: Vec<String> = match node {
            Some(n) => vec![n.to_string()],
            None => inv
                .helper_nodes()
                .map(|(n, _)| n.to_string())
                .filter(|n| scope.as_ref().is_none_or(|s| s.contains(n)))
                .collect(),
        };
        let mut nodes = Vec::with_capacity(names.len());
        // A grant's nodes whose projects could not be enumerated because
        // the node could not be reached: skipped, as `which_path` skips one.
        // Never asked with an empty scope, which would answer "outside every
        // project" for a path the grant may own.
        let mut unreachable = Vec::new();
        for n in names {
            // A path a deny rule covers is not classified: what project it
            // is in, or none, would say what is there.
            if self.path_denied(principal, gate.op, &n, path) {
                return Err(self.refuse(gate.op, named, "denied by deny rule"));
            }
            let projects = match gate.grant() {
                None => None,
                Some(_) => Some(
                    match discovery::project_roots(self.runner.as_ref(), &inv, &self.cfg, &n).await
                    {
                        Ok(roots) => roots,
                        Err(e @ HlError::Unreachable { .. }) => {
                            unreachable.push((n, e));
                            continue;
                        }
                        Err(e) => return self.conceal(principal, gate.op, &named, Err(e)),
                    }
                    .into_iter()
                    .filter(|(p, root)| {
                        permits(
                            principal,
                            gate.op,
                            &OpTarget::Project {
                                node: n.clone(),
                                project: p.clone(),
                                root: Some(root.clone()),
                            },
                        )
                    })
                    .map(|(p, _)| p)
                    .collect(),
                ),
            };
            nodes.push((n, projects));
        }
        if nodes.is_empty() && !unreachable.is_empty() {
            return Err(unreachable.swap_remove(0).1);
        }
        let r = hlctrl_core::explore::Explore {
            kubernetes: crate::k3s::scope(principal, gate.op),
            ..self.explore(&inv, principal.caller_role())
        }
        .which_path(path, &nodes)
        .await
        .map(|mut r| {
            r.which.skipped.extend(unreachable.iter().map(|(n, e)| {
                hlctrl_core::types::SkippedNode {
                    node: n.clone(),
                    error: hlctrl_core::error::error_chain(e),
                }
            }));
            r
        });
        let r = self.conceal(principal, gate.op, &named, r)?;
        let mut v = serde_json::to_value(r).unwrap_or_else(|_| json!({}));
        keep_next(principal, &mut v);
        Ok(v)
    }

    /// `homelab_describe`: authorize what the call names, then describe it.
    /// A project or service (op `describe.read`) is resolved and authorized
    /// as a project; a network or volume naming its `project` likewise, and
    /// one naming none on its node (a grant is then refused by the read: it
    /// must name its project); a dataset (op `describe.dataset`, operator
    /// only) on its node.
    pub(crate) async fn describe_for(
        &self,
        principal: &Principal,
        kind: hlctrl_core::explore::DescribeKind,
        project: Option<&str>,
        name: Option<&str>,
        node: Option<&str>,
    ) -> Result<Value, HlError> {
        use hlctrl_core::explore::{DescribeKind, DescribeReq, default_node};
        const READ: &str = "describe.read";
        const DATASET: &str = "describe.dataset";
        for (k, v) in [("project", project), ("name", name), ("node", node)] {
            if let Some(v) = v {
                resolve::reject_wildcard(k, v)?;
            }
        }
        let named = json!({"type": "describe", "kind": kind.as_str(), "project": project,
                           "name": name, "node": node});
        let (target_node, target_project, caller) = match kind {
            DescribeKind::Project | DescribeKind::Service => {
                let locator = project.or(name).ok_or_else(|| HlError::InvalidInput {
                    message: format!("kind {} needs `project` or `name`", kind.as_str()),
                })?;
                self.describe_project_target(principal, locator, node)
                    .await?
            }
            DescribeKind::Network | DescribeKind::Volume => match project {
                Some(pj) => self.describe_project_target(principal, pj, node).await?,
                None => {
                    let inv = self.load_inventory().await?;
                    let n = match node {
                        Some(n) => n.to_string(),
                        None => default_node(&inv, kind)?,
                    };
                    let auth = self.node_target(principal, READ, &n)?;
                    self.enforce_policy(READ, None, None)?;
                    (n, None, auth.caller())
                }
            },
            DescribeKind::Dataset => {
                let inv = self.load_inventory().await?;
                let n = match node {
                    Some(n) => n.to_string(),
                    None => default_node(&inv, kind)?,
                };
                let auth = self.node_target(principal, DATASET, &n)?;
                self.enforce_policy(DATASET, None, None)?;
                (n, None, auth.caller())
            }
        };
        let inv = self.load_inventory().await?;
        let req = DescribeReq {
            kind,
            node: target_node,
            project: target_project,
            name: match kind {
                // A service located through its own name keeps it.
                DescribeKind::Service => name.or(project).map(str::to_string),
                _ => name.map(str::to_string),
            },
        };
        let op = if kind == DescribeKind::Dataset {
            DATASET
        } else {
            READ
        };
        let r = self.explore(&inv, caller).describe(&req).await;
        let mut v = self.conceal(principal, op, &named, r)?;
        keep_next(principal, &mut v);
        Ok(v)
    }

    /// The project `locator` names, authorized for `describe.read`: its
    /// node, its name and the caller to read it as.
    async fn describe_project_target(
        &self,
        principal: &Principal,
        locator: &str,
        node: Option<&str>,
    ) -> Result<(String, Option<String>, CallerRole), HlError> {
        const READ: &str = "describe.read";
        let (_, auth) = self.project_target(principal, READ, locator, node).await?;
        let m = auth.project();
        self.enforce_policy(READ, Some(&m.project), None)?;
        Ok((m.node.clone(), Some(m.project.clone()), auth.caller()))
    }

    /// `homelab_status`, with the containers the gate keeps.
    pub(crate) async fn status_listed(
        &self,
        gate: &ListGate,
        node: Option<&str>,
        match_name: Option<&str>,
        all: bool,
    ) -> Result<hlctrl_core::types::StatusResult, HlError> {
        let principal = gate.principal();
        let named = json!({"type": "status", "node": node, "match": match_name});
        let scope = self.list_scope(gate, node, &named)?;
        let inv = self.load_inventory().await?;
        let op = gate.op;
        let nodes: BTreeSet<String> = node
            .map(str::to_string)
            .into_iter()
            .chain(scope.iter().flatten().cloned())
            .collect();
        let roots = self.root_index(principal, op, &inv, &nodes, true).await?;
        let result = discovery::status_with(
            self.runner.as_ref(),
            &inv,
            &self.cfg,
            node,
            match_name,
            all,
            StatusScope {
                mode: principal.name_match(),
                node: &|n| scope.as_ref().is_none_or(|s| s.contains(n)),
                container: &|n, row| {
                    let project = discovery::resolved_project(row);
                    let root = roots.get(n).and_then(|r| r.get(&project)).cloned();
                    gate.keep(&OpTarget::Container {
                        node: n.to_string(),
                        project,
                        container: row.name.clone(),
                        root,
                    })
                },
            },
        )
        .await;
        let mut result = self.conceal(principal, op, &named, result)?;
        let k3s = crate::k3s::scope(principal, op);
        if !k3s.is_empty() {
            kube::add_status(
                self.runner.as_ref(),
                &inv,
                &self.cfg,
                &k3s,
                node,
                match_name,
                all,
                &mut result,
            )
            .await;
        }
        Ok(result)
    }

    /// `homelab_nodes`: the inventory's nodes the gate keeps.
    pub(crate) async fn nodes_listed(
        &self,
        gate: &ListGate,
        node: Option<&str>,
        enabled_only: bool,
    ) -> Result<hlctrl_core::types::NodesResult, HlError> {
        // A grant naming a node no rule names is refused, the same whether
        // the inventory has it or not.
        self.list_scope(gate, node, &json!({"type": "node", "node": node}))?;
        let _guard = self.state_guard.read().await;
        let inv = Inventory::load(&self.cfg.inventory_path())?;
        let mut result = inv.as_nodes_result(enabled_only);
        if let Some(name) = node {
            result.nodes.retain(|n| n.name == name);
        }
        result.nodes.retain(|n| {
            gate.keep(&OpTarget::Node {
                node: n.name.clone(),
            })
        });
        Ok(result)
    }

    /// `homelab_check`: the compose projects of `service` the gate keeps,
    /// checked; each result is paired with the target it concerns (a failed
    /// target's error does not say which project it was). A grant that keeps
    /// none is refused like any call outside its scope; an operator with no
    /// match is `not_found`.
    pub(crate) async fn check_listed(
        &self,
        gate: &ListGate,
        service: &str,
        node: Option<&str>,
        registry: bool,
    ) -> Result<
        Vec<(
            hlctrl_compose::model::ComposeTarget,
            Result<hlctrl_compose::checker::ProjectCheck, HlError>,
        )>,
        HlError,
    > {
        let principal = gate.principal();
        let op = gate.op;
        let named = json!({"type": "service", "service": service, "node": node});
        let scope = self.list_scope(gate, node, &named)?;
        let targets = {
            // The inventory is read under the data guard, which is released
            // before any node is asked.
            let inv = self.load_inventory().await?;
            let found = discovery::which_scoped(
                self.runner.as_ref(),
                &inv,
                &self.cfg,
                service,
                node,
                principal.name_match(),
                &|n| scope.as_ref().is_none_or(|s| s.contains(n)),
            )
            .await;
            let mut found = self.conceal(principal, op, &named, found)?;
            self.fill_roots(principal, op, &inv, &mut found.matches, true)
                .await?;
            found.matches.retain(|m| gate.keep(&project_of(m)));
            if found.matches.is_empty() {
                return Err(match principal {
                    Principal::Grant(_) => self.refuse(op, named, "no project in scope matches"),
                    Principal::Operator { .. } => HlError::NotFound {
                        data: Default::default(),
                        message: format!("service '{service}' not found on any node"),
                    },
                });
            }
            // Unlike the write path this does NOT reject an ambiguous match:
            // checking every node a service runs on is a sensible read, and
            // each result carries its own `node`/`key`.
            crate::build_check_targets(
                &found.matches,
                &inv,
                &self.cfg.deploy_user,
                principal.caller_role(),
            )?
        };
        let results = hlctrl_compose::checker::check_targets(
            std::sync::Arc::clone(&self.runner),
            targets.clone(),
            registry,
        )
        .await;
        // One result per target, in input order.
        Ok(targets.into_iter().zip(results).collect())
    }

    /// `homelab_dataset_list` on `node` (or the node `pool` is on). A grant's
    /// call is checked by name first: a node one of its `dataset.list` rules
    /// names, or a pool one of them could cover; then the node is listed.
    /// A rule covering the node shows everything on it; a grant with only
    /// dataset rules there sees only the datasets they cover, grouped by
    /// pool with the pool's name alone: no pool sizes, health or hidden
    /// counts. For such a grant `depth` counts from each covered prefix
    /// (the prefix is level 0), not from the pool; with a `parent` it counts
    /// from the parent, which a prefix must cover. `recursive` lists every
    /// covered dataset. The row cap applies after the grant's filter, so a
    /// grant is never shown a truncation caused by datasets it cannot see.
    pub(crate) async fn dataset_listing(
        &self,
        gate: &ListGate,
        node: Option<&str>,
        pool: Option<&str>,
        scope: report::ListScope,
    ) -> Result<Value, HlError> {
        // A `parent` names its pool.
        let pool_of_parent = scope.parent().map(|p| p.pool().to_string());
        let pool = pool.or(pool_of_parent.as_deref());
        let depth = scope.depth();
        let principal = gate.principal();
        let op = gate.op;
        let named = json!({"type": "dataset_list", "node": node, "pool": pool});
        let candidates: BTreeSet<String> = match gate.grant() {
            None => BTreeSet::new(),
            Some(g) => {
                let nodes: BTreeSet<String> = match (node, pool) {
                    (_, Some(pool)) => g.spec.pool_nodes(op, node, pool),
                    (Some(n), None) => g
                        .spec
                        .nodes_for(op)
                        .into_iter()
                        .filter(|x| *x == n)
                        .collect(),
                    (None, None) => BTreeSet::new(),
                }
                .into_iter()
                .map(str::to_string)
                .collect();
                if nodes.is_empty() {
                    return Err(self.refuse(op, named, "no rule could cover the node or pool"));
                }
                nodes
            }
        };
        let inv = self.load_inventory().await?;
        let target_node = match (node, pool) {
            (Some(n), _) => n.to_string(),
            (None, Some(pool)) => match principal {
                Principal::Operator { .. } => {
                    resolve::resolve_node_for_pool(&inv, &self.runner, &self.cfg.deploy_user, pool)
                        .await?
                }
                Principal::Grant(_) => {
                    self.zfs_node(op, &inv, None, pool, Some(&candidates), &named)
                        .await?
                }
            },
            (None, None) => {
                return Err(HlError::InvalidInput {
                    message: "at least one of node, pool must be supplied".to_string(),
                });
            }
        };
        let node_wide = match gate.grant() {
            None => true,
            Some(g) => g.spec.covers_node(op, &target_node),
        };
        // A grant with only dataset rules on the node counts `depth` from
        // each covered prefix, so the pool is listed deep enough to reach
        // them; the filter below keeps what is within `depth` of one.
        let prefixes: Vec<grants::DatasetPrefix> = match gate.grant() {
            Some(g) if !node_wide => g
                .spec
                .dataset_prefixes(op, &target_node)
                .into_iter()
                .filter(|p| pool.is_none_or(|pool| p.pool() == pool))
                .cloned()
                .collect(),
            _ => Vec::new(),
        };
        // A grant with only dataset rules may name only a parent a prefix
        // covers; any other is refused like a dataset outside its scope.
        if !node_wide
            && let Some(parent) = scope.parent()
            && !prefixes.iter().any(|p| p.covers(&parent.to_string()))
        {
            return Err(self.refuse(
                op,
                json!({"type": "dataset", "node": target_node, "dataset": parent.to_string()}),
                "no dataset rule covers the parent",
            ));
        }
        let cap = scope.max_rows();
        // A deny rule on this node means some row of a node-wide listing may
        // be refused: the rows are filtered (and capped after it), though the
        // listing keeps the shape of a node-wide one.
        let denies = node_wide && gate.denies_on_node(&target_node);
        // A `parent` a deny refuses is refused like any dataset out of scope,
        // not answered with an empty listing that a missing parent would not
        // get.
        if denies
            && let Some(parent) = scope.parent()
            && denied_by_rule(
                principal,
                op,
                &dataset_of(&target_node, &parent.to_string()),
            )
        {
            return Err(self.refuse(
                op,
                json!({"type": "dataset", "node": target_node, "dataset": parent.to_string()}),
                "denied by deny rule",
            ));
        }
        let list_scope = if node_wide && denies {
            scope.clone().with_max_rows(report::FILTER_SCAN_ROWS)
        } else if node_wide {
            scope.clone()
        } else {
            // Read deep and wide enough to reach the covered datasets, then
            // filter and cap below.
            let widened = scope.clone().with_max_rows(report::FILTER_SCAN_ROWS);
            if scope.parent().is_some() {
                widened
            } else {
                let list_depth = grant_list_depth(&prefixes, depth);
                widened.with_depth(list_depth)
            }
        };

        // The grant's filter runs in the listing, before each kept row's
        // `sharenfs` read: a row out of scope, or past the cap, costs no
        // `zfs get`. Depth below a prefix applies to a pool listing only; a
        // `parent` or `recursive` listing is bounded by the core scope, then
        // by the prefixes. A row of another pool than `pool` (dropped below)
        // is neither kept nor counted.
        let by_prefix_depth = scope.parent().is_none() && !scope.recursive();
        // A deny rule on a path refuses a dataset mounted at or beneath it,
        // whatever the dataset's name.
        let mount_denied = |mount: Option<&str>| {
            mount.is_some_and(|m| {
                denied_by_rule(
                    principal,
                    op,
                    &OpTarget::Mountpoint {
                        node: target_node.clone(),
                        path: m.to_string(),
                    },
                )
            })
        };
        let keep = |name: &str, mount: Option<&str>| {
            if mount_denied(mount) {
                return false;
            }
            if node_wide {
                // Only a deny rule narrows a listing of the whole node.
                return gate.keep(&dataset_of(&target_node, name));
            }
            if pool.is_some_and(|pool| name.split('/').next() != Some(pool)) {
                return false;
            }
            match depth_below_prefix(&prefixes, name) {
                Some(below) if by_prefix_depth && below > depth => false,
                _ => gate.keep(&dataset_of(&target_node, name)),
            }
        };
        let filter = (!node_wide || denies).then_some(report::RowFilter { keep: &keep, cap });
        let report = report::build_storage_report_filtered(
            std::sync::Arc::clone(&self.runner),
            &inv,
            &self.cfg,
            principal.caller_role(),
            Some(&target_node),
            &list_scope,
            filter,
        )
        .await;
        let mut volume = self
            .conceal(principal, op, &named, report)?
            .volumes
            .into_iter()
            .next()
            .expect("build_storage_report with Some(node) returns exactly one volume on success");

        // A per-node failure is carried per node by the report builder; with
        // a single targeted node it is this call's error.
        if let report::NodeVolumesResult::Error { message } = &volume.result {
            return Err(HlError::Fs(message.clone()));
        }

        // A btrfs listing has no per-row filter, so a node rule with a deny
        // rule on the node cannot be answered without listing what the deny
        // names: refused.
        if denies && matches!(volume.result, report::NodeVolumesResult::Btrfs { .. }) {
            return Err(self.refuse(
                op,
                json!({"type": "node", "node": target_node}),
                "a deny rule on a btrfs node: its listing cannot be filtered",
            ));
        }

        // A pool the node does not list is concealed from a grant like any
        // other miss; the btrfs-with-pool refusal is about the input, not
        // the node's contents, and is returned as is.
        if let Some(pool) = pool {
            match report::narrow_to_pool(&mut volume, pool) {
                Ok(()) => {}
                Err(missing @ HlError::NotFound { .. }) => {
                    return self.conceal(principal, op, &named, Err(missing));
                }
                Err(e) => return Err(e),
            }
        }

        if node_wide {
            gate.keep(&OpTarget::Node {
                node: target_node.clone(),
            });
            return Ok(serde_json::to_value(&volume).unwrap_or_else(|_| json!({})));
        }
        match &volume.result {
            report::NodeVolumesResult::Zfs { pools, .. } => {
                let pools: Vec<Value> = pools
                    .iter()
                    // The rows are the filter's (above), capped.
                    .filter(|p| !p.datasets.is_empty())
                    .map(|p| {
                        json!({
                            "name": p.name,
                            "datasets": p.datasets,
                            "truncated": p.truncated,
                        })
                    })
                    .collect();
                Ok(json!({
                    "node": volume.node,
                    "backend": volume.backend,
                    "status": "zfs",
                    "pools": pools,
                }))
            }
            // A dataset rule names a ZFS dataset; a btrfs node's listing
            // needs a rule covering the node.
            report::NodeVolumesResult::Btrfs { .. } => Err(self.refuse(
                op,
                json!({"type": "node", "node": target_node}),
                "a btrfs listing needs a node rule",
            )),
            report::NodeVolumesResult::Error { .. } => {
                unreachable!("handled above before the grant filter is reached")
            }
        }
    }

    /// The projects a scoped caller's `homelab_drift` reads (by node and
    /// name), the nodes they are on and the caller each is read for (`None`:
    /// the admin, every project): those the gate keeps on the nodes the
    /// rules list. The caller is a grant or an OAuth operator restricted by
    /// `principals`. Each project's caller is resolved for that project
    /// alone ([`crate::role::caller_for`]), so one project's allowance never
    /// judges another's. A caller whose rules keep none is refused like any
    /// call outside its scope.
    pub(crate) async fn drift_scope(
        &self,
        gate: &ListGate,
        inv: &Inventory,
        node: Option<&str>,
    ) -> Result<Option<DriftScope>, HlError> {
        let named = json!({"type": "node", "node": node});
        let Some(nodes) = self.list_scope(gate, node, &named)? else {
            return Ok(None);
        };
        let policy = self.policy.current();
        let mut scope = DriftScope::default();
        for (name, _) in inv.helper_nodes() {
            if !nodes.contains(name) || node.is_some_and(|n| n != name) {
                continue;
            }
            let roots = discovery::project_roots(self.runner.as_ref(), inv, &self.cfg, name)
                .await
                .unwrap_or_default();
            for (project, root) in roots {
                let t = OpTarget::Project {
                    node: name.to_string(),
                    project: project.clone(),
                    root: Some(root),
                };
                if gate.keep(&t) {
                    let caller = crate::role::caller_for(
                        gate.principal(),
                        std::slice::from_ref(&t),
                        &[],
                        &policy,
                    );
                    scope
                        .callers
                        .insert((name.to_string(), project.clone()), caller);
                    scope.projects.insert((name.to_string(), project));
                    if !scope.nodes.iter().any(|n| n == name) {
                        scope.nodes.push(name.to_string());
                    }
                }
            }
        }
        if scope.projects.is_empty() {
            return Err(self.refuse(gate.op, named, "no rule keeps a project there"));
        }
        Ok(Some(scope))
    }

    /// The nodes a scoped caller's list call may ask: those the rules of its
    /// grant, or of its `principals` entry when it is an OAuth operator
    /// restricted by one ([`principal::client_limit`]), list the op on (none
    /// at all for a client that is no longer listed); a `node` outside them
    /// refuses the call before anything is asked. `None` (every node) for
    /// every other operator.
    fn list_scope(
        &self,
        gate: &ListGate,
        node: Option<&str>,
        named: &Value,
    ) -> Result<Option<BTreeSet<String>>, HlError> {
        let nodes: BTreeSet<String> = if let Some(g) = gate.grant() {
            g.spec
                .nodes_for(gate.op)
                .into_iter()
                .map(str::to_string)
                .collect()
        } else if gate.principal().is_oauth_operator()
            && let Some(limit) = principal::client_limit()
        {
            match limit {
                principal::ClientLimit::Rules(spec) => spec
                    .nodes_for(gate.op)
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                principal::ClientLimit::Nothing => BTreeSet::new(),
            }
        } else {
            return Ok(None);
        };
        if node.is_some_and(|n| !nodes.contains(n)) {
            return Err(self.refuse(gate.op, named.clone(), "no rule lists the op on that node"));
        }
        Ok(Some(nodes))
    }
}

/// What [`HomelabServer::compose_run`] ran: the node, the scheduler key and
/// the results.
pub(crate) struct ComposeRun {
    pub node: String,
    pub key: String,
    pub results: Vec<hlctrl_compose::event::ComposeResult>,
}

/// The inventory entry of `node`, which the call resolved to: a miss means
/// the inventory changed under the call.
pub(crate) fn node_entry<'a>(
    inv: &'a Inventory,
    node: &str,
) -> Result<&'a hlctrl_core::inventory::NodeEntry, HlError> {
    inv.get(node).ok_or_else(|| HlError::UnknownNode {
        node: node.to_string(),
    })
}

/// One project's entry of a `homelab_compose_standards` response.
pub(crate) fn standards_value(
    node: &str,
    project: &str,
    report: Option<&hlctrl_core::standards::StandardsReport>,
) -> Value {
    let mut v = json!({"node": node, "project": project});
    if let Some(r) = report {
        v["checked"] = json!(r.checked);
        v["findings"] = json!(r.findings);
        v["summary"] = json!(r.summary);
        if let Some(e) = &r.drift_error {
            v["drift_error"] = json!(e);
        }
    }
    v
}
