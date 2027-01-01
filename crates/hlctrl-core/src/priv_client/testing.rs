//! An in-process node helper for tests: the real `hlctrl-priv` server loop,
//! run over `UnixStream::pair()`, with no SSH and no root.
//!
//! [`FakeHelper`] is an [`SshRunner`] whose [`priv_client`] reaches that
//! server, so code under test takes it wherever it takes a runner. Its
//! `run_remote*` methods panic: the ctrl surface has no route to a node but
//! the helper (§12.2), and a test that reaches a shell command is a bug.
//!
//! Two ways to answer calls, freely mixed (a handler registered with
//! [`on`](FakeHelper::on) replaces whatever answered that op before):
//!
//! - **Canned handlers** — [`on`](FakeHelper::on) and
//!   [`on_ctx`](FakeHelper::on_ctx) register a typed closure per op. Every
//!   call they answer is recorded with its params ([`calls`](FakeHelper::calls)).
//! - **The real ops** — [`with_runtime`](FakeHelper::with_runtime) serves
//!   every op the helper implements against a [`Runtime`], e.g. one built
//!   over roots in a tempdir by [`RuntimeFixture`].
//!
//! `lock.session` is recorded ([`sessions`](FakeHelper::sessions)) and, with
//! no runtime, granted as asked (or refused, [`fail_sessions`](FakeHelper::fail_sessions)).
//!
//! Available to this crate's unit tests, and to other crates through the
//! `test-support` feature.
//!
//! [`SshRunner`]: crate::ssh::SshRunner
//! [`priv_client`]: crate::ssh::SshRunner::priv_client

#![allow(clippy::unwrap_used, clippy::missing_panics_doc)]

use std::collections::{BTreeMap, HashMap};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::sync::{Arc, Mutex};

use hlctrl_priv::ops::{Runtime, RuntimePolicySource, register_all};
use hlctrl_priv::policy::schema::{FsSection, RootEntry};
use hlctrl_priv::proto::HelperError;
use hlctrl_priv::proto::digest::OpDigest;
use hlctrl_priv::proto::method::Method;
use hlctrl_priv::proto::ops::{
    Features, LockSessionParams, LockSessionResult, MetaPolicyGet, NoParams, Op, Platform,
    PolicyGetResult,
};
use hlctrl_priv::proto::types::RootName;
use hlctrl_priv::server::{
    CallContext, CallLog, CallRecord, Dispatcher, PolicyLoadError, PolicySource, Server,
    SessionGuard, SessionOpener, StaticHost, StaticPolicy, peer_cred,
};
use serde_json::Value;

use super::{ChannelEnd, HelperConn, PrivClient, PrivTransport};
use crate::error::SshError;
use crate::remote_cmd::RemoteCmd;
use crate::ssh::{SshLine, SshOutput, SshRunner};

/// One call a canned handler answered.
#[derive(Debug, Clone)]
pub struct Call {
    /// The host the client was built for.
    pub host: String,
    pub method: Method,
    /// The params as the helper decoded them, re-encoded.
    pub params: Value,
    /// Whether the call ran inside a `lock.session`.
    pub in_session: bool,
}

/// One `lock.session` request.
#[derive(Debug, Clone)]
pub struct SessionCall {
    pub host: String,
    pub params: LockSessionParams,
}

/// One call as the server's call log saw it: every op, canned or real.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedCall {
    pub host: String,
    pub op: String,
    /// The error code, 0 for success.
    pub code: i32,
}

type Registration = Arc<dyn Fn(&mut Dispatcher, &Recorder) + Send + Sync>;

#[derive(Default)]
struct Inner {
    regs: Mutex<BTreeMap<Method, Registration>>,
    calls: Mutex<Vec<Call>>,
    sessions: Mutex<Vec<SessionCall>>,
    log: Mutex<Vec<LoggedCall>>,
    runtime: Mutex<Option<Arc<Runtime>>>,
    features: Mutex<Features>,
    session_error: Mutex<Option<HelperError>>,
    /// The digest `meta.hello` reports: the canned policy's.
    policy_digest: Mutex<Option<String>>,
    /// What `meta.hello` reports as `op_digests`, when not this build's own.
    op_digests: Mutex<Option<BTreeMap<String, OpDigest>>>,
    /// The `helper_version` `meta.hello` reports, when not this build's.
    helper_version: Mutex<Option<String>>,
    /// The platform `meta.hello` reports, when not Debian.
    platform: Mutex<Option<Platform>>,
    /// One transport per host, so the hello and policy caches live as long
    /// as the fake, as they live as long as a pooled session.
    transports: Mutex<HashMap<String, Arc<dyn PrivTransport>>>,
    /// Refuse every new connection (a node that went away).
    connect_fails: std::sync::atomic::AtomicBool,
    /// Fail every new connection as a lost node does:
    /// [`HlError::Unreachable`](crate::error::HlError::Unreachable).
    node_lost: std::sync::atomic::AtomicBool,
    /// The hosts whose policy does not load: served the recovery set only.
    broken_policy: Mutex<std::collections::HashSet<String>>,
    /// The containers whose canned detail is held back, and until when.
    held_detail: Arc<Mutex<HashMap<String, std::time::Instant>>>,
}

/// What a registration closure records into, for one connection.
#[derive(Clone)]
struct Recorder {
    host: String,
    inner: Arc<Inner>,
}

/// An in-process helper. Cheap to clone; clones share everything.
#[derive(Clone, Default)]
pub struct FakeHelper {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for FakeHelper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeHelper").finish_non_exhaustive()
    }
}

/// The helper's refusal of a tenant for an admin-only op.
fn admin_only(op: &str, project: &hlctrl_priv::proto::types::ProjectName) -> HelperError {
    HelperError::new(
        hlctrl_priv::proto::ErrorKind::Denied,
        format!("{op} is the admin's"),
    )
    .with("rule", hlctrl_priv::ops::compose::ADMIN_ONLY)
    .with("target", project.as_str())
}

/// The plan the fake baseline ops report for `changes`: what the real
/// helper's digest is to its writes, here the changes' JSON.
fn fake_plan(changes: &[hlctrl_priv::proto::docker_ops::BaselineChange]) -> String {
    format!(
        "plan:{}",
        serde_json::to_string(changes).unwrap_or_default()
    )
}

/// A baseline op's refusal of a stale `expect`, as the helper answers it
/// (`conflict`, reason `changed`).
fn expected(
    expect: Option<&str>,
    plan: &str,
    project: &hlctrl_priv::proto::types::ProjectName,
) -> Result<(), HelperError> {
    match expect {
        Some(e) if e != plan => Err(HelperError::new(
            hlctrl_priv::proto::ErrorKind::Conflict,
            "the baseline change is not the one that was approved",
        )
        .with("reason", "changed")
        .with("target", project.as_str())),
        _ => Ok(()),
    }
}

impl FakeHelper {
    /// A helper with no ops but the server's own (`meta.hello`,
    /// `lock.session`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Answer `docker.container_inspect` for any container with
    /// `privileged` (§10.6), the read the MCP server's `exec_privileged`
    /// approval trigger makes before an admin's `docker.exec`.
    pub fn with_container_privileged(&self, privileged: bool) -> &Self {
        use hlctrl_priv::proto::docker_ops::{ContainerInspect, DockerContainerInspect};
        self.on::<DockerContainerInspect, _>(move |p| {
            Ok(ContainerInspect {
                id: "0".repeat(64),
                name: p.container.as_str().into(),
                image_id: format!("sha256:{}", "1".repeat(64)),
                image_ref: "img:latest".into(),
                state: "running".into(),
                pid: 1,
                privileged,
                unjudged_mounts: vec![],
                labels: Default::default(),
            })
        })
    }

    /// Answer `compose.config` with `report` whatever is asked: the dry run
    /// the approval gate reads (`items`, `refusals`, `baseline`).
    pub fn with_config_report(
        &self,
        report: hlctrl_priv::proto::docker_ops::ConfigReport,
    ) -> &Self {
        use hlctrl_priv::proto::docker_ops::ComposeConfig;
        self.on_ctx::<ComposeConfig, _>(move |ctx, p| {
            // Drain the candidate, as the helper does.
            if let Some(c) = &p.candidate {
                ctx.read_input(&c.content)?;
            }
            Ok(report.clone())
        })
    }

    /// Answer `compose.baseline_add` as the helper does for the admin:
    /// every item counted as added to an existing record, reported as one
    /// change per scope (a service, or the project's own items); a tenant
    /// `role` is `denied` (rule `admin_only`). The calls are recorded.
    pub fn with_baseline_add(&self) -> &Self {
        use hlctrl_priv::baseline::item::Item;
        use hlctrl_priv::proto::docker_ops::{
            BaselineAddResult, BaselineChange, BaselineItemView, ComposeBaselineAdd,
        };
        use hlctrl_priv::proto::role::Role;
        self.on::<ComposeBaselineAdd, _>(|p| match p.role {
            Role::Admin => {
                let mut changes: Vec<BaselineChange> = Vec::new();
                for a in &p.items {
                    let service = a.service.as_ref().map(|s| s.as_str().to_string());
                    let view = BaselineItemView {
                        item: a.item.clone(),
                        elevated: matches!(a.item, Item::Privileged),
                    };
                    match changes.iter_mut().find(|c| c.service == service) {
                        Some(c) => c.added.push(view),
                        None => changes.push(BaselineChange {
                            project: p.project.clone(),
                            service,
                            added: vec![view],
                            removed: Vec::new(),
                            repinned: false,
                            seeded: false,
                        }),
                    }
                }
                let plan = fake_plan(&changes);
                expected(p.expect.as_deref(), &plan, &p.project)?;
                Ok(BaselineAddResult {
                    created: false,
                    added: p.items.len(),
                    changes,
                    plan,
                })
            }
            Role::Tenant(_) => Err(admin_only("compose.baseline_add", &p.project)),
        })
    }

    /// Answer `compose.baseline_set` as the helper does for the admin, with
    /// `changes` as what the service's ceiling gained and lost; a tenant
    /// `role` is `denied` (rule `admin_only`). The calls are recorded.
    pub fn with_baseline_set(
        &self,
        changes: Vec<hlctrl_priv::proto::docker_ops::BaselineChange>,
    ) -> &Self {
        use hlctrl_priv::proto::docker_ops::{BaselineChangeResult, ComposeBaselineSet};
        use hlctrl_priv::proto::role::Role;
        self.on::<ComposeBaselineSet, _>(move |p| match p.role {
            Role::Admin => {
                let plan = fake_plan(&changes);
                expected(p.expect.as_deref(), &plan, &p.project)?;
                Ok(BaselineChangeResult {
                    created: false,
                    changes: changes.clone(),
                    plan,
                })
            }
            Role::Tenant(_) => Err(admin_only("compose.baseline_set", &p.project)),
        })
    }

    /// Answer `compose.baseline_remove` as the helper does for the admin:
    /// the item reported as removed from its scope; a tenant `role` is
    /// `denied` (rule `admin_only`). The calls are recorded.
    pub fn with_baseline_remove(&self) -> &Self {
        use hlctrl_priv::baseline::item::Item;
        use hlctrl_priv::proto::docker_ops::{
            BaselineChange, BaselineChangeResult, BaselineItemView, ComposeBaselineRemove,
        };
        use hlctrl_priv::proto::role::Role;
        self.on::<ComposeBaselineRemove, _>(|p| match p.role {
            Role::Admin => {
                let changes = vec![BaselineChange {
                    project: p.project.clone(),
                    service: p.service.as_ref().map(|s| s.as_str().to_string()),
                    added: Vec::new(),
                    removed: vec![BaselineItemView {
                        elevated: matches!(p.item, Item::Privileged),
                        item: p.item,
                    }],
                    repinned: false,
                    seeded: false,
                }];
                let plan = fake_plan(&changes);
                expected(p.expect.as_deref(), &plan, &p.project)?;
                Ok(BaselineChangeResult {
                    created: false,
                    changes,
                    plan,
                })
            }
            Role::Tenant(_) => Err(admin_only("compose.baseline_remove", &p.project)),
        })
    }

    /// Answer `compose.baseline_forget` as the helper does for the admin:
    /// `removed` is true the first time a project is forgotten and false
    /// after (the fake holds a record for every project once); a tenant
    /// `role` is `denied` (rule `admin_only`). The calls are recorded.
    pub fn with_baseline_forget(&self) -> &Self {
        use hlctrl_priv::proto::docker_ops::{BaselineForgetResult, ComposeBaselineForget};
        use hlctrl_priv::proto::role::Role;
        let forgotten = std::sync::Mutex::new(std::collections::BTreeSet::new());
        self.on::<ComposeBaselineForget, _>(move |p| match p.role {
            Role::Admin => Ok(BaselineForgetResult {
                removed: forgotten
                    .lock()
                    .unwrap()
                    .insert(p.project.as_str().to_string()),
            }),
            Role::Tenant(_) => Err(admin_only("compose.baseline_forget", &p.project)),
        })
    }

    /// Answer `docker.container_detail` with a running container that has
    /// `env` (every value whole, none withheld) and no compose labels, for
    /// code that reads a container's env before it acts on it
    /// (`docker.exec`'s scrub names).
    pub fn with_container_env(&self, env: &[(&str, &str)]) -> &Self {
        use hlctrl_priv::proto::docker_ops::{
            ContainerDetail, DetailState, DockerContainerDetail, EnvVar,
        };
        let env: Vec<EnvVar> = env
            .iter()
            .map(|(n, v)| EnvVar {
                name: (*n).into(),
                value: (*v).into(),
                truncated: false,
                withheld: false,
            })
            .collect();
        self.on::<DockerContainerDetail, _>(move |p| {
            Ok(ContainerDetail {
                id: "0".repeat(64),
                name: p.container.as_str().into(),
                image_ref: "img:latest".into(),
                state: DetailState {
                    status: "running".into(),
                    exit_code: 0,
                    restart_count: 0,
                    started_at: "t".into(),
                    finished_at: "f".into(),
                    error: String::new(),
                    oom_killed: false,
                },
                health: None,
                env: env.clone(),
                env_withheld: 0,
                mounts: vec![],
                networks: vec![],
                labels: BTreeMap::new(),
                restart_policy: "always".into(),
                truncated: false,
                redactions: 0,
                scrub_incomplete: false,
            })
        })
    }

    /// Have [`with_stopped_containers`](Self::with_stopped_containers) answer
    /// for `container` no sooner than `until`.
    pub fn hold_container_detail(&self, container: &str, until: std::time::Instant) -> &Self {
        let mut held = self.inner.held_detail.lock().unwrap();
        held.insert(container.to_string(), until);
        drop(held);
        self
    }

    /// Answer `docker.container_detail` for the stopped containers `of`: each
    /// with its networks and whether it is a compose one-off. Any other
    /// container is refused, as an inspect that fails is.
    pub fn with_stopped_containers(&self, of: &[(&str, &[&str], bool)]) -> &Self {
        use hlctrl_priv::proto::docker_ops::{
            ContainerDetail, DetailNetwork, DetailState, DockerContainerDetail,
        };
        let of: BTreeMap<String, (Vec<String>, bool)> = of
            .iter()
            .map(|(name, nets, oneoff)| {
                let nets = nets.iter().map(ToString::to_string).collect();
                (name.to_string(), (nets, *oneoff))
            })
            .collect();
        let held = Arc::clone(&self.inner.held_detail);
        self.on::<DockerContainerDetail, _>(move |p| {
            let until = held.lock().unwrap().get(p.container.as_str()).copied();
            if let Some(at) = until {
                std::thread::sleep(at.saturating_duration_since(std::time::Instant::now()));
            }
            let Some((nets, oneoff)) = of.get(p.container.as_str()) else {
                return Err(HelperError::new(
                    hlctrl_priv::proto::ErrorKind::Internal,
                    "no inspect",
                ));
            };
            let oneoff = if *oneoff { "True" } else { "False" };
            Ok(ContainerDetail {
                id: "0".repeat(64),
                name: p.container.as_str().into(),
                image_ref: "img:latest".into(),
                state: DetailState {
                    status: "exited".into(),
                    exit_code: 0,
                    restart_count: 0,
                    started_at: "t".into(),
                    finished_at: "f".into(),
                    error: String::new(),
                    oom_killed: false,
                },
                health: None,
                env: vec![],
                env_withheld: 0,
                mounts: vec![],
                networks: nets
                    .iter()
                    .map(|n| DetailNetwork {
                        name: n.clone(),
                        ip: String::new(),
                        aliases: vec![],
                        gw_priority: None,
                    })
                    .collect(),
                labels: BTreeMap::from([("com.docker.compose.oneoff".into(), oneoff.into())]),
                restart_policy: "no".into(),
                truncated: false,
                redactions: 0,
                scrub_incomplete: false,
            })
        })
    }

    /// Answer `docker.networks` with `networks` for the admin; a tenant
    /// `role` is `denied` (`tenant_scope`), as the helper answers.
    pub fn with_networks(
        &self,
        networks: Vec<hlctrl_priv::proto::docker_ops::NetworkRow>,
    ) -> &Self {
        use hlctrl_priv::proto::docker_ops::{DockerNetworks, NetworksResult};
        use hlctrl_priv::proto::role::Role;
        self.on::<DockerNetworks, _>(move |p| match p.role {
            Role::Admin => Ok(NetworksResult {
                networks: networks.clone(),
                truncated: false,
            }),
            Role::Tenant(_) => Err(tenant_scope("docker.networks")),
        })
    }

    /// Answer `docker.network_remove` against `networks`, as the helper
    /// judges: a built-in is `denied` (`builtin_network`), an unknown name
    /// `not_found`, a label other than `expect_project` `conflict`
    /// (`project_mismatch`), a tenant outside the label's project `denied`
    /// (`tenant_scope`), a network with members `conflict` (`in_use`, with
    /// `containers`). The calls are recorded; nothing is removed from the
    /// list.
    pub fn with_network_remove(
        &self,
        networks: Vec<hlctrl_priv::proto::docker_ops::NetworkRow>,
    ) -> &Self {
        use hlctrl_priv::proto::ErrorKind;
        use hlctrl_priv::proto::docker_ops::{
            BUILTIN_NETWORKS, DockerNetworkRemove, NetworkRemoveResult,
        };
        use hlctrl_priv::proto::types::ProjectName;
        self.on::<DockerNetworkRemove, _>(move |p| {
            let name = p.name.as_str();
            if BUILTIN_NETWORKS.contains(&name) {
                return Err(HelperError::new(ErrorKind::Denied, "built-in network")
                    .with("rule", hlctrl_priv::ops::docker::BUILTIN_NETWORK)
                    .with("target", name));
            }
            let row = networks.iter().find(|n| n.name == name).ok_or_else(|| {
                HelperError::new(
                    ErrorKind::NotFound,
                    format!("network {name:?} does not exist"),
                )
                .with("target", name)
            })?;
            let project = row.compose_project();
            if let Some(expect) = &p.expect_project
                && project != Some(expect.as_str())
            {
                return Err(HelperError::new(ErrorKind::Conflict, "project mismatch")
                    .with("reason", "project_mismatch")
                    .with("target", name));
            }
            let held = project
                .and_then(|l| ProjectName::parse(l).ok())
                .is_some_and(|l| role_holds(&p.role, &l));
            if !held && !matches!(p.role, hlctrl_priv::proto::role::Role::Admin) {
                return Err(tenant_scope(name));
            }
            if !row.members.is_empty() {
                let containers: Vec<&str> =
                    row.members.iter().map(|m| m.container.as_str()).collect();
                return Err(HelperError::new(ErrorKind::Conflict, "in use")
                    .with("reason", "in_use")
                    .with("target", name)
                    .with("containers", containers));
            }
            Ok(NetworkRemoveResult {
                name: row.name.clone(),
                id: row.id.clone(),
                project: project.map(str::to_string),
            })
        })
    }

    /// Answer `docker.volume_ls` and `docker.volume_remove` from `volumes`,
    /// as the helper judges: the list is the admin's (`tenant_scope` for a
    /// tenant); a removal of an unknown name is `not_found`, of a label other
    /// than `expect_project` `conflict` (`project_mismatch`), by a tenant
    /// outside the label's project `denied` (`tenant_scope`), of a volume
    /// with containers `conflict` (`in_use`, with `containers` and
    /// `running`). A removal takes the volume out of the list, so a later
    /// listing shows the post-state.
    pub fn with_volume_store(
        &self,
        volumes: Vec<hlctrl_priv::proto::docker_ops::VolumeDetail>,
    ) -> &Self {
        use hlctrl_priv::proto::ErrorKind;
        use hlctrl_priv::proto::docker_ops::{
            DockerVolumeLs, DockerVolumeRemove, VolumeLsResult, VolumeRemoveResult,
        };
        use hlctrl_priv::proto::role::Role;
        use hlctrl_priv::proto::types::ProjectName;
        let store = std::sync::Arc::new(std::sync::Mutex::new(volumes));
        let list = store.clone();
        self.on::<DockerVolumeLs, _>(move |p| match p.role {
            Role::Admin => Ok(VolumeLsResult {
                volumes: list.lock().unwrap().clone(),
                truncated: false,
            }),
            Role::Tenant(_) => Err(tenant_scope("docker.volume_ls")),
        });
        self.on::<DockerVolumeRemove, _>(move |p| {
            let name = p.name.as_str();
            let mut store = store.lock().unwrap();
            let row = store.iter().find(|v| v.name == name).ok_or_else(|| {
                HelperError::new(
                    ErrorKind::NotFound,
                    format!("volume {name:?} does not exist"),
                )
                .with("target", name)
            })?;
            let project = row.project.clone();
            if let Some(expect) = &p.expect_project
                && project.as_deref() != Some(expect.as_str())
            {
                return Err(HelperError::new(ErrorKind::Conflict, "project mismatch")
                    .with("reason", "project_mismatch")
                    .with("target", name));
            }
            let held = project
                .as_deref()
                .and_then(|l| ProjectName::parse(l).ok())
                .is_some_and(|l| role_holds(&p.role, &l));
            if !held && !matches!(p.role, Role::Admin) {
                return Err(tenant_scope(name));
            }
            if !row.containers.is_empty() {
                let containers: Vec<&str> = row
                    .containers
                    .iter()
                    .map(|c| c.container.as_str())
                    .collect();
                let running: Vec<&str> = row
                    .containers
                    .iter()
                    .filter(|c| c.running)
                    .map(|c| c.container.as_str())
                    .collect();
                return Err(HelperError::new(ErrorKind::Conflict, "in use")
                    .with("reason", "in_use")
                    .with("target", name)
                    .with("containers", containers)
                    .with("running", running));
            }
            store.retain(|v| v.name != name);
            Ok(VolumeRemoveResult {
                name: name.to_string(),
                project,
            })
        })
    }

    /// Answer `zfs.rename_keys` and `zfs.rename` for the admin: the keys are
    /// EX on `from` and `to` with SH on their ancestors, and the rename
    /// (recorded) succeeds inside any session, its mountpoints `None`, and
    /// is `lock_violation` (`not_held`) outside one. A tenant `role` is
    /// `denied` (`admin_only`) by both.
    pub fn with_zfs_rename(&self) -> &Self {
        use hlctrl_priv::lock::KeySet;
        use hlctrl_priv::proto::ErrorKind;
        use hlctrl_priv::proto::ops::LockMode;
        use hlctrl_priv::proto::role::Role;
        use hlctrl_priv::proto::zfs_ops::{
            ZfsDestroyKeysResult, ZfsRename, ZfsRenameKeys, ZfsRenameResult,
        };
        let admin_only = |target: String| {
            HelperError::new(ErrorKind::Denied, "zfs.rename is the admin's")
                .with("rule", hlctrl_priv::ops::compose::ADMIN_ONLY)
                .with("target", target)
        };
        self.on::<ZfsRenameKeys, _>(move |p| {
            if !matches!(p.role, Role::Admin) {
                return Err(admin_only(p.from.to_string()));
            }
            let mut keys = KeySet::dataset(p.from.name(), LockMode::Ex);
            keys.extend(&KeySet::dataset(p.to.name(), LockMode::Ex));
            Ok(ZfsDestroyKeysResult {
                keys: keys.to_wire(),
            })
        });
        self.on_ctx::<ZfsRename, _>(move |ctx, p| {
            if !matches!(p.role, Role::Admin) {
                return Err(admin_only(p.from.to_string()));
            }
            if ctx.session().is_none() {
                return Err(HelperError::new(
                    ErrorKind::LockViolation,
                    "zfs.rename must run in a session",
                )
                .with("reason", "not_held"));
            }
            Ok(ZfsRenameResult {
                from: p.from.to_string(),
                to: p.to.to_string(),
                mountpoint_before: None,
                mountpoint_after: None,
            })
        })
    }

    /// Answer `host.ref_scan` with `result` for the admin; a tenant `role`
    /// is `denied` (`admin_only`). The calls (needles and scopes) are
    /// recorded.
    pub fn with_ref_scan(&self, result: hlctrl_priv::proto::host_ops::RefScanResult) -> &Self {
        use hlctrl_priv::proto::host_ops::HostRefScan;
        use hlctrl_priv::proto::role::Role;
        self.on::<HostRefScan, _>(move |p| match p.role {
            Role::Admin => Ok(result.clone()),
            Role::Tenant(_) => Err(HelperError::new(
                hlctrl_priv::proto::ErrorKind::Denied,
                "host.ref_scan is the admin's",
            )
            .with("rule", hlctrl_priv::ops::compose::ADMIN_ONLY)
            .with("target", "host.ref_scan")),
        })
    }

    /// Answer `compose.drift` from `drift` (project name to its result), for
    /// the admin or a tenant holding the project; an unknown project is
    /// `not_found`.
    pub fn with_compose_drift(
        &self,
        drift: Vec<(&str, hlctrl_priv::proto::docker_ops::DriftResult)>,
    ) -> &Self {
        use hlctrl_priv::proto::docker_ops::ComposeDrift;
        let drift: BTreeMap<String, hlctrl_priv::proto::docker_ops::DriftResult> =
            drift.into_iter().map(|(p, r)| (p.to_string(), r)).collect();
        self.on::<ComposeDrift, _>(move |p| {
            if !role_holds(&p.role, &p.project) {
                return Err(tenant_scope(p.project.as_str()));
            }
            drift.get(p.project.as_str()).cloned().ok_or_else(|| {
                HelperError::new(
                    hlctrl_priv::proto::ErrorKind::NotFound,
                    format!("no project {}", p.project),
                )
                .with("target", p.project.as_str())
            })
        })
    }

    /// Answer `secret.dir_ensure` for the admin or a tenant holding the
    /// project: `created` the first time a project is asked for, then not.
    pub fn with_secret_dir_ensure(&self) -> &Self {
        use hlctrl_priv::proto::fs_ops::{SecretDirEnsure, SecretDirEnsureResult};
        let made = Arc::new(Mutex::new(std::collections::BTreeSet::<String>::new()));
        self.on::<SecretDirEnsure, _>(move |p| {
            if !role_holds(&p.role, &p.project) {
                return Err(tenant_scope(p.project.as_str()));
            }
            let created = made.lock().unwrap().insert(p.project.to_string());
            Ok(SecretDirEnsureResult {
                path: format!("/srv/{}/secrets", p.project),
                created,
            })
        })
    }

    /// Answer `docker.volumes` from `volumes` (project, volume name): the
    /// asked project's, for the admin or a tenant holding it.
    pub fn with_volumes(&self, volumes: &[(&str, &str)]) -> &Self {
        use hlctrl_priv::proto::docker_ops::{DockerVolumes, VolumeRow, VolumesResult};
        let volumes: Vec<(String, String)> = volumes
            .iter()
            .map(|(p, v)| ((*p).to_string(), (*v).to_string()))
            .collect();
        self.on::<DockerVolumes, _>(move |p| {
            if !role_holds(&p.role, &p.project) {
                return Err(tenant_scope(p.project.as_str()));
            }
            Ok(VolumesResult {
                volumes: volumes
                    .iter()
                    .filter(|(project, _)| project == p.project.as_str())
                    .map(|(_, name)| VolumeRow {
                        name: name.clone(),
                        driver: "local".into(),
                    })
                    .collect(),
                truncated: false,
            })
        })
    }

    /// Answer `docker.container_labels` from `containers` (name and every
    /// label it carries), as the helper does: only the keys asked for, a
    /// project's containers by their `com.docker.compose.project` label,
    /// and a tenant refused (`tenant_scope`) without a project of its own.
    /// Every container counts as running.
    pub fn with_container_labels(
        &self,
        containers: Vec<(
            String,
            BTreeMap<hlctrl_priv::proto::docker_ops::WellKnownLabel, String>,
        )>,
    ) -> &Self {
        use hlctrl_priv::proto::docker_ops::{
            ContainerLabelsResult, ContainerLabelsRow, DockerContainerLabels, WellKnownLabel,
        };
        self.on::<DockerContainerLabels, _>(move |p| {
            match &p.project {
                Some(project) if !role_holds(&p.role, project) => {
                    return Err(tenant_scope(project.as_str()));
                }
                None if !matches!(p.role, hlctrl_priv::proto::role::Role::Admin) => {
                    return Err(tenant_scope("docker.container_labels"));
                }
                _ => {}
            }
            Ok(ContainerLabelsResult {
                containers: containers
                    .iter()
                    .filter(|(_, labels)| {
                        p.project.as_ref().is_none_or(|project| {
                            labels
                                .get(&WellKnownLabel::ComposeProject)
                                .map(String::as_str)
                                == Some(project.as_str())
                        })
                    })
                    .enumerate()
                    .map(|(i, (name, labels))| ContainerLabelsRow {
                        container: name.clone(),
                        id: format!("{i:064x}"),
                        values: p
                            .keys
                            .iter()
                            .filter_map(|k| {
                                labels.get(&k).map(|v| (k.as_str().to_string(), v.clone()))
                            })
                            .collect(),
                    })
                    .collect(),
                truncated: false,
            })
        })
    }

    /// Answer `O` with `f`, recording each call.
    pub fn on<O, F>(&self, f: F) -> &Self
    where
        O: Op + 'static,
        F: Fn(O::Params) -> Result<O::Result, HelperError> + Send + Sync + 'static,
    {
        self.on_ctx::<O, _>(move |_ctx, p| f(p))
    }

    /// Answer `O` with `f`, which also gets the call's context (to read an
    /// input stream or write output streams), recording each call.
    pub fn on_ctx<O, F>(&self, f: F) -> &Self
    where
        O: Op + 'static,
        F: Fn(&mut CallContext<'_>, O::Params) -> Result<O::Result, HelperError>
            + Send
            + Sync
            + 'static,
    {
        let f = Arc::new(f);
        let reg: Registration = Arc::new(move |d: &mut Dispatcher, rec: &Recorder| {
            let f = f.clone();
            let rec = rec.clone();
            d.register::<O, _>(move |ctx, p| {
                let in_session = ctx.session().is_some();
                rec.inner.calls.lock().unwrap().push(Call {
                    host: rec.host.clone(),
                    method: O::METHOD,
                    params: serde_json::to_value(&p).unwrap_or(Value::Null),
                    in_session,
                });
                f(ctx, p)
            });
        });
        self.inner.regs.lock().unwrap().insert(O::METHOD, reg);
        self
    }

    /// Answer `meta.policy_get` with `policy`; `meta.hello` reports its
    /// digest. Calling it again replaces the policy, as an edit of the
    /// node's policy file does.
    pub fn with_policy(&self, policy: PolicyGetResult) -> &Self {
        *self.inner.policy_digest.lock().unwrap() = Some(policy.digest.clone());
        self.on::<MetaPolicyGet, _>(move |NoParams {}| Ok(policy.clone()))
    }

    /// Serve every op the helper implements from `rt` (canned handlers still
    /// win). `rt`'s policy is the one `meta.policy_get` answers, and its
    /// locker serves `lock.session`.
    pub fn with_runtime(&self, rt: Arc<Runtime>) -> &Self {
        *self.inner.runtime.lock().unwrap() = Some(rt);
        self
    }

    /// The features `meta.hello` reports.
    pub fn with_features(&self, features: Features) -> &Self {
        *self.inner.features.lock().unwrap() = features;
        self
    }

    /// Report `digests` as `meta.hello`'s `op_digests`, standing in for a
    /// helper of another build (an empty map: one that reports none).
    ///
    /// Every connection opened after the call is served with them, as a
    /// replaced helper binary serves every connection after the swap. A
    /// host's cached hello does not change with it: a client sees the new
    /// digests only when it fetches `meta.hello` again — the first call on
    /// that host, every [`PrivClient::policy`], or the re-fetch before a
    /// refusal (see [`crate::priv_client::HelloCell`]).
    pub fn with_op_digests(&self, digests: BTreeMap<String, OpDigest>) -> &Self {
        *self.inner.op_digests.lock().unwrap() = Some(digests);
        self
    }

    /// Report `version` as `meta.hello`'s `helper_version`. Callable from a
    /// canned handler (a clone of the fake shares it) to stand in for an
    /// update that replaces the binary: every connection opened after the
    /// call reports the new version, and a client sees it when it fetches
    /// `meta.hello` again.
    pub fn with_helper_version(&self, version: &str) -> &Self {
        *self.inner.helper_version.lock().unwrap() = Some(version.to_string());
        self
    }

    /// Report `platform` as `meta.hello`'s `platform` (default Debian).
    pub fn with_platform(&self, platform: Platform) -> &Self {
        *self.inner.platform.lock().unwrap() = Some(platform);
        self
    }

    /// Serve `host` as a helper whose policy does not load (`broken`) or
    /// does (`!broken`). A broken host answers as the real helper does: only
    /// `meta.hello` (with an empty `policy_digest`) and the recovery op
    /// `policy.sync` (when a handler is registered for it), one call per
    /// connection; every other op is refused.
    pub fn with_broken_policy(&self, host: &str, broken: bool) -> &Self {
        let mut set = self.inner.broken_policy.lock().unwrap();
        if broken {
            set.insert(host.to_string());
        } else {
            set.remove(host);
        }
        self
    }

    /// Refuse every `lock.session` with `e` (e.g. `locked`).
    pub fn fail_sessions(&self, e: HelperError) -> &Self {
        *self.inner.session_error.lock().unwrap() = Some(e);
        self
    }

    /// Refuse (or again accept) every new connection, as a node that went
    /// away does. Callable from a handler.
    pub fn fail_connections(&self, fail: bool) -> &Self {
        self.inner
            .connect_fails
            .store(fail, std::sync::atomic::Ordering::SeqCst);
        self
    }

    /// Fail (or again accept) every new connection as a lost node does:
    /// with the typed [`HlError::Unreachable`](crate::error::HlError::Unreachable)
    /// the real transport gives, where [`fail_connections`](Self::fail_connections)
    /// gives a bare I/O error. Callable from a handler.
    pub fn lose_node(&self, lost: bool) -> &Self {
        self.inner
            .node_lost
            .store(lost, std::sync::atomic::Ordering::SeqCst);
        self
    }

    /// Every call a canned handler answered, in order.
    pub fn calls(&self) -> Vec<Call> {
        self.inner.calls.lock().unwrap().clone()
    }

    /// The calls of one method, in order.
    pub fn calls_of(&self, m: Method) -> Vec<Call> {
        self.calls().into_iter().filter(|c| c.method == m).collect()
    }

    /// The methods of every recorded call, in order, leaving out
    /// `meta.policy_get` and `meta.hello` (cache fills, not operations).
    pub fn methods(&self) -> Vec<Method> {
        self.calls()
            .into_iter()
            .map(|c| c.method)
            .filter(|m| !matches!(m, Method::MetaPolicyGet | Method::MetaHello))
            .collect()
    }

    /// Every `lock.session` request, in order.
    pub fn sessions(&self) -> Vec<SessionCall> {
        self.inner.sessions.lock().unwrap().clone()
    }

    /// Every call the server's call log saw, canned or real.
    pub fn logged(&self) -> Vec<LoggedCall> {
        self.inner.log.lock().unwrap().clone()
    }

    /// A client for `host`, as [`SshRunner::priv_client`] hands out.
    pub fn client(&self, host: &str) -> PrivClient {
        let transport = {
            let mut map = self.inner.transports.lock().unwrap();
            map.entry(host.to_string())
                .or_insert_with(|| {
                    let this = self.clone();
                    let host = host.to_string();
                    let lost = this.clone();
                    let node = host.clone();
                    let transport = Arc::new(Served {
                        fake: this,
                        host,
                        hello: Arc::new(super::HelloCell::new()),
                        policy: Arc::new(super::PolicyCell::new()),
                    });
                    Arc::new(Lossy {
                        inner: transport,
                        fake: lost,
                        node,
                    }) as Arc<dyn PrivTransport>
                })
                .clone()
        };
        PrivClient::new(host, transport)
    }

    fn server(&self, host: &str) -> Server {
        let rec = Recorder {
            host: host.to_string(),
            inner: self.inner.clone(),
        };
        let rt = self.inner.runtime.lock().unwrap().clone();
        let mut d = Dispatcher::new();
        if let Some(rt) = &rt {
            register_all(&mut d, rt);
        }
        for reg in self.inner.regs.lock().unwrap().values() {
            reg(&mut d, &rec);
        }
        let policy: Box<dyn PolicySource> = match &rt {
            Some(rt) => Box::new(RuntimePolicySource(rt.clone())),
            None => Box::new(StaticPolicy {
                peer_uid: own_uid(),
                digest: self
                    .inner
                    .policy_digest
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| "sha256:fake".to_string()),
            }),
        };
        let broken = self.inner.broken_policy.lock().unwrap().contains(host);
        let policy: Box<dyn PolicySource> = if broken {
            Box::new(BrokenPolicy)
        } else {
            policy
        };
        let features = *self.inner.features.lock().unwrap();
        let op_digests = self.inner.op_digests.lock().unwrap().clone();
        let mut recovery = Dispatcher::new();
        if let Some(reg) = self.inner.regs.lock().unwrap().get(&Method::PolicySync) {
            reg(&mut recovery, &rec);
        }
        let server = Server::new(
            policy,
            Box::new(StaticHost {
                platform: (*self.inner.platform.lock().unwrap()).unwrap_or(Platform::Debian),
                features,
            }),
            d,
        )
        .with_sessions(Box::new(Opener {
            rec: rec.clone(),
            runtime: rt,
        }))
        .with_log(Box::new(Log(rec)))
        .with_recovery(recovery, Some(own_uid()));
        let server = match op_digests {
            Some(d) => server.with_op_digests(d),
            None => server,
        };
        match self.inner.helper_version.lock().unwrap().clone() {
            Some(v) => server.with_helper_version(v),
            None => server,
        }
    }
}

/// The transport of a [`FakeHelper`]: each connection is a thread running the
/// real server loop over a socket pair.
///
/// On a node every connection is its own helper process (`Accept=yes`), so its
/// lock session ends with the process, before anything the client does next
/// can reach a lock. Here every connection shares one in-process `Locker`, and
/// a session guard is dropped by the server thread only once it has read the
/// client's hang-up, which the client does not wait for: the next step of a
/// test then saw the previous step's keys still held, an `order` or `mode`
/// violation (or a lost fd) that depends on thread scheduling. A connection's
/// [`ChannelEnd`] therefore waits for its server thread to finish when the
/// client drops the connection, so a closed session has released its keys by
/// the time the client moves on.
struct Served {
    fake: FakeHelper,
    host: String,
    hello: Arc<super::HelloCell>,
    policy: Arc<super::PolicyCell>,
}

/// Longest [`Served`] waits for a server thread after its client dropped the
/// connection; a bound only so a half-dropped connection cannot hang a test.
const SERVER_EXIT_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// A connection's server thread, joined (bounded) when the client drops it.
struct ServerThread(std::sync::mpsc::Receiver<()>);

#[async_trait::async_trait]
impl ChannelEnd for ServerThread {
    async fn exit_code(&mut self) -> Option<i32> {
        None
    }
}

impl Drop for ServerThread {
    fn drop(&mut self) {
        // `Ok` when the thread said it finished, `Disconnected` when it ended
        // having dropped the sender; only a timeout means it is still serving.
        let _ = self.0.recv_timeout(SERVER_EXIT_WAIT);
    }
}

#[async_trait::async_trait]
impl PrivTransport for Served {
    async fn connect(&self) -> Result<HelperConn, crate::error::HlError> {
        if self
            .fake
            .inner
            .connect_fails
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused).into());
        }
        let (client, srv) = StdUnixStream::pair()?;
        let server = self.fake.server(&self.host);
        let (done, exited) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            if let Ok(write) = srv.try_clone() {
                server.serve(srv, write);
            }
            let _ = done.send(());
        });
        client.set_nonblocking(true)?;
        let stream = tokio::net::UnixStream::from_std(client)?;
        Ok(HelperConn::from(stream).with_end(Box::new(ServerThread(exited))))
    }

    async fn hello_cache(&self) -> Result<Arc<super::HelloCell>, crate::error::HlError> {
        Ok(self.hello.clone())
    }

    async fn policy_cache(&self) -> Result<Arc<super::PolicyCell>, crate::error::HlError> {
        Ok(self.policy.clone())
    }
}

/// A transport that fails like a lost node while [`FakeHelper::lose_node`] is
/// on, and otherwise is `inner`.
struct Lossy {
    inner: Arc<dyn PrivTransport>,
    fake: FakeHelper,
    node: String,
}

#[async_trait::async_trait]
impl PrivTransport for Lossy {
    async fn connect(&self) -> Result<super::HelperConn, crate::error::HlError> {
        if self
            .fake
            .inner
            .node_lost
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(SshError::Connection {
                node: self.node.clone(),
                message: "connection lost".to_string(),
                source: None,
            }
            .into());
        }
        self.inner.connect().await
    }

    async fn hello_cache(&self) -> Result<Arc<super::HelloCell>, crate::error::HlError> {
        self.inner.hello_cache().await
    }

    async fn policy_cache(&self) -> Result<Arc<super::PolicyCell>, crate::error::HlError> {
        self.inner.policy_cache().await
    }
}

/// The helper's `tenant_scope` refusal of `target`.
pub fn tenant_scope(target: &str) -> HelperError {
    HelperError::new(
        hlctrl_priv::proto::ErrorKind::Denied,
        format!("{target} is outside this caller's projects"),
    )
    .with("rule", hlctrl_priv::ops::caller::TENANT_SCOPE)
    .with("target", target)
}

/// Whether `role` may touch `project`: the admin always, a tenant holding it.
pub fn role_holds(
    role: &hlctrl_priv::proto::role::Role,
    project: &hlctrl_priv::proto::types::ProjectName,
) -> bool {
    match role {
        hlctrl_priv::proto::role::Role::Admin => true,
        hlctrl_priv::proto::role::Role::Tenant(t) => t.projects().contains(project),
    }
}

/// The `peer_uid` a [`RuntimeFixture`] policy names for a test running as
/// `uid`: that uid, or for root (as CI runs the tests) [`ROOT_RUN_PEER_UID`].
///
/// A policy may not name uid 0, on the helper or on the controller, which
/// validates what `meta.policy_get` returns; neither rule bends for tests.
/// None needs to: the helper serves a root peer whatever uid its policy
/// names, so a root run is served by the same check a node applies.
pub fn policy_peer_uid(uid: u32) -> u32 {
    if uid == 0 { ROOT_RUN_PEER_UID } else { uid }
}

/// The policy's `peer_uid` in a [`RuntimeFixture`] built by root: `nobody`.
pub const ROOT_RUN_PEER_UID: u32 = 65534;

/// The test process's own uid: the peer every in-process connection reports.
pub fn own_uid() -> u32 {
    let (a, _b) = StdUnixStream::pair().unwrap();
    peer_cred(&a).unwrap().uid
}

/// The policy of a helper whose policy file does not load.
struct BrokenPolicy;

impl PolicySource for BrokenPolicy {
    fn load(&self) -> Result<Box<dyn hlctrl_priv::server::PeerPolicy>, PolicyLoadError> {
        Err(PolicyLoadError::Invalid(
            "the test's policy is broken".into(),
        ))
    }
}

struct Log(Recorder);

impl CallLog for Log {
    fn record(&self, r: &CallRecord<'_>) {
        self.0.inner.log.lock().unwrap().push(LoggedCall {
            host: self.0.host.clone(),
            op: r.op.to_string(),
            code: r.code,
        });
    }
}

struct Opener {
    rec: Recorder,
    runtime: Option<Arc<Runtime>>,
}

struct Granted;

impl SessionGuard for Granted {
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

impl SessionOpener for Opener {
    fn open(
        &self,
        ctx: &mut CallContext<'_>,
        params: LockSessionParams,
    ) -> Result<(LockSessionResult, Box<dyn SessionGuard>), HelperError> {
        self.rec.inner.sessions.lock().unwrap().push(SessionCall {
            host: self.rec.host.clone(),
            params: params.clone(),
        });
        if let Some(e) = self.rec.inner.session_error.lock().unwrap().clone() {
            return Err(e);
        }
        match &self.runtime {
            Some(rt) => rt.locker.open(ctx, params),
            None => Ok((
                LockSessionResult {
                    held: params.keys,
                    since: "2026-01-01T00:00:00Z".to_string(),
                },
                Box::new(Granted),
            )),
        }
    }
}

#[async_trait::async_trait]
impl SshRunner for FakeHelper {
    async fn run_remote(
        &self,
        host: &str,
        _user: &str,
        command: &RemoteCmd,
    ) -> Result<SshOutput, SshError> {
        panic!(
            "ctrl code ran a shell command on {host}: {}; every node operation goes through the helper",
            command.to_command_string()
        )
    }

    async fn run_remote_streaming(
        &self,
        host: &str,
        _user: &str,
        command: &RemoteCmd,
        _tx: tokio::sync::mpsc::Sender<SshLine>,
    ) -> Result<SshOutput, SshError> {
        panic!(
            "ctrl code ran a shell command on {host}: {}; every node operation goes through the helper",
            command.to_command_string()
        )
    }

    async fn run_remote_with_stdin(
        &self,
        host: &str,
        _user: &str,
        command: &RemoteCmd,
        _stdin: &[u8],
    ) -> Result<SshOutput, SshError> {
        panic!(
            "ctrl code ran a shell command on {host}: {}; every node operation goes through the helper",
            command.to_command_string()
        )
    }

    fn priv_client(&self, host: &str, _user: &str) -> PrivClient {
        self.client(host)
    }
}

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

/// A `meta.policy_get` result with `roots` (`(name, path, projects)`) and
/// `fs`, for canned-handler tests. Its paths need not exist.
pub fn policy(roots: &[(&str, &str, bool)], fs: FsSection) -> PolicyGetResult {
    PolicyGetResult {
        digest: "sha256:fake".to_string(),
        peer_uid: 991,
        roots: roots
            .iter()
            .map(|(name, path, projects)| {
                (
                    RootName::parse(name).unwrap(),
                    RootEntry {
                        path: (*path).to_string(),
                        projects: *projects,
                    },
                )
            })
            .collect(),
        fs,
        ttl_property: None,
    }
}

// ---------------------------------------------------------------------------
// A real runtime over a tempdir
// ---------------------------------------------------------------------------

/// A helper [`Runtime`] over roots in a tempdir, for tests that want the real
/// ops (file reads and writes, CAS, ownership defaults) rather than canned
/// answers. The policy's peer uid is the test's own; see [`policy_peer_uid`]
/// for a run as root.
pub struct RuntimeFixture {
    pub dir: tempfile::TempDir,
    pub rt: Arc<Runtime>,
    /// The helper's lock and holder directories, on [`LOCK_TMPFS`].
    _locks: tempfile::TempDir,
}

/// Where a [`RuntimeFixture`] keeps its lock directories: the helper refuses
/// a lock directory that is not on tmpfs (§9.1), and `/dev/shm` is tmpfs on
/// every Linux host and in every container these tests run in.
pub const LOCK_TMPFS: &str = "/dev/shm";

/// A fixture cannot be built here: print why and let the test return, or, when
/// `HLCTRL_REQUIRE_FULL_TESTS` is set (CI; any value but empty or `0`), panic so
/// that a skipped test is a failure, not a pass. The same rule as
/// `hlctrl-priv`'s `tests/support/require.rs`.
fn skip(reason: impl std::fmt::Display) {
    if std::env::var("HLCTRL_REQUIRE_FULL_TESTS").is_ok_and(|v| !v.is_empty() && v != "0") {
        panic!(
            "test cannot run: {reason}. HLCTRL_REQUIRE_FULL_TESTS is set, so a skipped test fails"
        );
    }
    eprintln!("skipping: {reason}");
}

impl RuntimeFixture {
    /// Build a runtime from `policy_yaml`, in which every `{root}` is
    /// replaced by the tempdir's path. `layout` runs first, with that path, to
    /// create the roots and their contents. `version` and `peer_uid` are
    /// supplied; the text must not set them.
    ///
    /// `None` (after [`skip`]'s note, or a panic under `HLCTRL_REQUIRE_FULL_TESTS`) when the tempdir is reached through a
    /// symlink, which the helper's roots refuse.
    ///
    /// # Panics
    ///
    /// When [`LOCK_TMPFS`] cannot hold the lock directories: every op that
    /// locks would fail, and skipping would read as a pass.
    pub fn new(layout: impl FnOnce(&std::path::Path), policy_yaml: &str) -> Option<Self> {
        use hlctrl_priv::compose::project::ComposeProjectResolver;
        use hlctrl_priv::exec::Programs;
        use hlctrl_priv::fsops::accounts::AccountDb;
        use hlctrl_priv::fsops::resolve::Roots;
        use hlctrl_priv::lock::{LockDirs, Locker};
        use hlctrl_priv::policy::load::parse_policy;
        use hlctrl_priv::proto::stream::Sha256Hex;
        use std::os::unix::fs::DirBuilderExt;

        let uid = own_uid();
        let dir = tempfile::tempdir().unwrap();
        let t = dir.path();
        let locks = tempfile::tempdir_in(LOCK_TMPFS)
            .unwrap_or_else(|e| panic!("no {LOCK_TMPFS} for the helper's lock directory: {e}"));
        for d in ["locks", "holders"] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(locks.path().join(d))
                .unwrap();
        }
        layout(t);
        let yaml = format!(
            "version: 1\npeer_uid: {}\n{}",
            policy_peer_uid(uid),
            policy_yaml.replace("{root}", &t.display().to_string())
        );
        let policy = parse_policy(&yaml).expect("fixture policy is valid");
        let roots = match Roots::open(&policy) {
            Ok(r) => r,
            Err((name, e)) => {
                skip(format!("root {name} did not open ({e})"));
                return None;
            }
        };
        let dirs = LockDirs::new(locks.path().join("locks"), locks.path().join("holders"));
        if let Err(e) = dirs.check() {
            panic!("the helper refuses the lock directory under {LOCK_TMPFS}: {e}");
        }
        let locker = Locker::new(dirs);
        let programs = Arc::new(Programs::none(Platform::Debian));
        let rt = Arc::new(Runtime {
            policy,
            digest: format!("sha256:{}", Sha256Hex::of(yaml.as_bytes())),
            policy_path: "/etc/hlctrl/policy.yaml".to_string(),
            roots,
            accounts: AccountDb::system(),
            projects: Box::new(ComposeProjectResolver::new(programs.clone())),
            locker,
            programs,
            // No program runs here (`Programs::none`), so no compose op
            // reaches the store.
            baseline: hlctrl_priv::baseline::store::BaselineStore::system(),
        });
        Some(Self {
            dir,
            rt,
            _locks: locks,
        })
    }

    /// The tempdir's path.
    pub fn path(&self) -> &std::path::Path {
        self.dir.path()
    }

    /// A [`FakeHelper`] serving this runtime.
    pub fn helper(&self) -> FakeHelper {
        let h = FakeHelper::new();
        h.with_runtime(self.rt.clone());
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::guard::{Operation, Target};
    use crate::fs::path::NormPath;
    use hlctrl_priv::proto::ErrorKind;
    use hlctrl_priv::proto::docker_ops::DockerImageLs;
    use hlctrl_priv::proto::fs_ops::{PathStat, PathStatParams};

    #[tokio::test]
    async fn canned_handlers_answer_and_are_recorded() {
        let h = FakeHelper::new();
        h.with_policy(policy(
            &[("docker", "/pool1/docker", true)],
            FsSection {
                allow_paths: vec!["/pool1/docker/**".into()],
                ..Default::default()
            },
        ));
        h.on::<PathStat, _>(|_p: PathStatParams| {
            Err(HelperError::new(ErrorKind::NotFound, "gone"))
        });
        let c = h.priv_client("box4", "hlctrl");
        let pol = c.policy().await.unwrap();
        let path = NormPath::parse("/pool1/docker/web/a").unwrap();
        assert!(
            pol.guard()
                .evaluate(Target::Path(&path), Operation::Mutate)
                .is_allowed()
        );
        let r = pol.path_ref(&path).unwrap();
        let err = c
            .call::<PathStat>(&PathStatParams {
                role: crate::priv_client::proto::Role::Admin,
                path: r.into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, crate::HlError::NotFound { .. }), "{err:?}");
        let calls = h.calls_of(Method::PathStat);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].host, "box4");
        assert_eq!(calls[0].params["path"]["rel"], "web/a");
        // The policy is cached per host, like a pooled session's.
        h.priv_client("box4", "hlctrl").policy().await.unwrap();
        assert_eq!(h.calls_of(Method::MetaPolicyGet).len(), 1);
    }

    /// `compose_baseline_add` sends the project, the role and the items; a
    /// tenant role is `denied` with rule `admin_only`.
    #[tokio::test]
    async fn compose_baseline_add_sends_its_items_and_a_tenant_is_denied() {
        use crate::priv_client::proto::Role;
        use hlctrl_priv::baseline::item::Item;
        use hlctrl_priv::proto::docker_ops::BaselineAddItem;
        use hlctrl_priv::proto::types::{ProjectName, ServiceName};
        let h = FakeHelper::new();
        h.with_baseline_add();
        let c = h.priv_client("box4", "hlctrl");
        let project = ProjectName::parse("web").unwrap();
        let items = vec![BaselineAddItem {
            service: Some(ServiceName::parse("web").unwrap()),
            item: Item::Privileged,
        }];
        let r = c
            .compose_baseline_add(&project, &Role::Admin, items.clone(), false, None)
            .await
            .unwrap();
        assert_eq!((r.created, r.added), (false, 1));
        let calls = h.calls_of(Method::ComposeBaselineAdd);
        assert_eq!(calls[0].params["project"], "web");
        assert_eq!(calls[0].params["role"], "admin");
        assert_eq!(
            calls[0].params["items"],
            serde_json::json!([{"service": "web", "item": {"kind": "privileged"}}])
        );
        let tenant = Role::tenant(hlctrl_priv::proto::role::ProjectSet::one(project.clone()));
        let err = c
            .compose_baseline_add(&project, &tenant, items, false, None)
            .await
            .unwrap_err();
        match err {
            crate::HlError::Denied { data, .. } => assert_eq!(data["rule"], "admin_only"),
            other => panic!("expected Denied; got {other:?}"),
        }
    }

    /// The policy is re-validated per call against the digest `meta.hello`
    /// reports: a rule added on the node applies to the next operation, over
    /// the same pooled session.
    #[tokio::test]
    async fn a_changed_policy_is_refetched_on_the_next_call() {
        let h = FakeHelper::new();
        let mut first = policy(&[("docker", "/pool1/docker", true)], FsSection::default());
        first.digest = "sha256:one".into();
        h.with_policy(first);
        let c = h.priv_client("box4", "hlctrl");
        assert_eq!(c.policy().await.unwrap().digest(), "sha256:one");
        assert_eq!(c.policy().await.unwrap().digest(), "sha256:one");
        assert_eq!(
            h.calls_of(Method::MetaPolicyGet).len(),
            1,
            "unchanged: cached"
        );
        let hellos = h.logged().iter().filter(|c| c.op == "meta.hello").count();
        assert_eq!(hellos, 2, "checked on every call");

        let mut second = policy(
            &[("docker", "/pool1/docker", true)],
            FsSection {
                redact: vec![hlctrl_priv::policy::schema::RedactRule {
                    path: "/pool1/docker/*/secrets.yaml".into(),
                    mask_keys: vec!["password".into()],
                    ..Default::default()
                }],
                ..Default::default()
            },
        );
        second.digest = "sha256:two".into();
        h.with_policy(second);
        let p = h.priv_client("box4", "hlctrl").policy().await.unwrap();
        assert_eq!(p.digest(), "sha256:two");
        assert_eq!(p.policy().redact().len(), 1);
        assert_eq!(h.calls_of(Method::MetaPolicyGet).len(), 2);
    }

    fn hellos(h: &FakeHelper) -> usize {
        h.logged().iter().filter(|c| c.op == "meta.hello").count()
    }

    /// This build's digests with `op`'s params digest replaced.
    fn digests_with_other_params(op: Method) -> BTreeMap<String, OpDigest> {
        let mut d = hlctrl_priv::proto::digest::op_digests().clone();
        d.get_mut(op.as_str()).unwrap().params = "0".repeat(64);
        d
    }

    /// A helper serving `docker.image_ls`, reporting `digests`.
    fn image_ls_helper(digests: BTreeMap<String, OpDigest>) -> FakeHelper {
        let h = FakeHelper::new();
        h.on::<DockerImageLs, _>(|_| Ok(vec![]));
        h.with_op_digests(digests);
        h
    }

    /// A refused op re-fetches `meta.hello` once before refusing, so a node
    /// whose helper binary was replaced recovers on the next call, over the
    /// same pooled session; a refusal that stands costs exactly one re-fetch.
    #[tokio::test]
    async fn a_stale_refusal_recovers_once_the_helper_is_fixed() {
        let h = image_ls_helper(digests_with_other_params(Method::DockerImageLs));
        let c = h
            .client("box4")
            .with_hello_refresh_interval(std::time::Duration::ZERO);
        let err = c.call::<DockerImageLs>(&NoParams {}).await.unwrap_err();
        assert!(
            matches!(err, crate::HlError::HelperSchemaMismatch { .. }),
            "{err:?}"
        );
        assert_eq!(hellos(&h), 2, "the first hello and one re-fetch");
        assert!(h.calls_of(Method::DockerImageLs).is_empty(), "nothing sent");

        // The binary is replaced; the pooled session (the cache) is not.
        h.with_op_digests(hlctrl_priv::proto::digest::op_digests().clone());
        c.call::<DockerImageLs>(&NoParams {}).await.unwrap();
        assert_eq!(hellos(&h), 3, "one re-fetch found it fixed");
        assert_eq!(h.calls_of(Method::DockerImageLs).len(), 1);

        // Matching digests: no hello at all.
        c.call::<DockerImageLs>(&NoParams {}).await.unwrap();
        h.client("box4")
            .call::<DockerImageLs>(&NoParams {})
            .await
            .unwrap();
        assert_eq!(hellos(&h), 3, "a cleared op re-fetches nothing");
    }

    /// Open a session on `c` holding one project lock.
    async fn open_session(c: &PrivClient) -> crate::priv_client::PrivSession {
        use hlctrl_priv::proto::ops::{Holder, HolderTool, LockKey, LockKind, LockMode};
        let key = LockKey {
            kind: LockKind::Project,
            name: "web".into(),
            mode: LockMode::Ex,
        };
        let holder = Holder {
            tool: HolderTool::Cli,
            op: "test".into(),
            reason: None,
        };
        c.session(vec![key], 0, holder).await.unwrap()
    }

    /// A session is bound to the hello current when it opened: its
    /// connection is served by the helper process started for it, so a
    /// refused op stays refused for the session's life — re-fetching no
    /// hello and opening no connection — and the session stays usable for
    /// other ops. A session opened after the helper is fixed is cleared.
    #[tokio::test]
    async fn a_session_is_bound_to_the_hello_it_opened_with() {
        use hlctrl_priv::proto::docker_ops::{DfResult, DockerDf};
        let h = image_ls_helper(digests_with_other_params(Method::DockerImageLs));
        h.on::<DockerDf, _>(|_| Ok(DfResult::default()));
        let c = h
            .client("box4")
            .with_hello_refresh_interval(std::time::Duration::ZERO);
        let mut s = open_session(&c).await;
        let before = h.logged().len();
        let refused = |e: crate::HlError| {
            assert!(
                matches!(
                    e,
                    crate::HlError::HelperSchemaMismatch {
                        op: Method::DockerImageLs,
                        ..
                    }
                ),
                "{e:?}"
            );
        };
        refused(s.call::<DockerImageLs>(&NoParams {}).await.unwrap_err());

        // The binary is replaced under the open session.
        h.with_op_digests(hlctrl_priv::proto::digest::op_digests().clone());
        refused(s.call::<DockerImageLs>(&NoParams {}).await.unwrap_err());
        assert_eq!(
            h.logged().len(),
            before,
            "no hello re-fetch, no request on any connection"
        );
        assert!(h.calls_of(Method::DockerImageLs).is_empty(), "nothing sent");
        s.call::<DockerDf>(&NoParams {}).await.unwrap();
        assert!(h.calls_of(Method::DockerDf)[0].in_session);
        drop(s);

        let mut s = open_session(&c).await;
        s.call::<DockerImageLs>(&NoParams {}).await.unwrap();
        assert!(h.calls_of(Method::DockerImageLs)[0].in_session);
    }

    /// A session opened while the pooled hello refuses an op (here not
    /// `lock.session` itself) re-fetches `meta.hello` before it opens its
    /// own connection, and is bound to the fresh hello.
    #[tokio::test]
    async fn a_session_open_revalidates_a_stale_hello_first() {
        let h = image_ls_helper(digests_with_other_params(Method::DockerImageLs));
        let c = h
            .client("box4")
            .with_hello_refresh_interval(std::time::Duration::ZERO);
        c.call::<DockerImageLs>(&NoParams {}).await.unwrap_err();
        assert_eq!(hellos(&h), 2);
        h.with_op_digests(hlctrl_priv::proto::digest::op_digests().clone());

        let n = h.logged().len();
        let mut s = open_session(&c).await;
        let ops: Vec<String> = h.logged()[n..].iter().map(|l| l.op.clone()).collect();
        assert_eq!(ops, ["meta.hello", "lock.session"], "fetched, then opened");
        s.call::<DockerImageLs>(&NoParams {}).await.unwrap();
        assert_eq!(hellos(&h), 3, "the session's call fetched nothing");

        // A pooled hello that refuses nothing is not re-fetched.
        drop(s);
        open_session(&c).await;
        assert_eq!(hellos(&h), 3);
    }

    /// A hello without digests checks nothing, so a call re-fetches it (once)
    /// and is checked as soon as the helper reports digests.
    #[tokio::test]
    async fn a_hello_without_digests_is_revalidated() {
        let h = image_ls_helper(BTreeMap::new());
        let c = h
            .client("box4")
            .with_hello_refresh_interval(std::time::Duration::ZERO);
        c.call::<DockerImageLs>(&NoParams {}).await.unwrap();
        assert_eq!(hellos(&h), 2, "the first hello and one re-fetch");
        h.with_op_digests(digests_with_other_params(Method::DockerImageLs));
        let err = c.call::<DockerImageLs>(&NoParams {}).await.unwrap_err();
        assert!(
            matches!(err, crate::HlError::HelperSchemaMismatch { .. }),
            "{err:?}"
        );
        assert_eq!(hellos(&h), 3);
        assert_eq!(h.calls_of(Method::DockerImageLs).len(), 1);
    }

    /// Within the refresh interval, a refused call is refused against the
    /// cached hello without fetching it again.
    #[tokio::test]
    async fn refusals_within_the_interval_fetch_nothing() {
        let h = image_ls_helper(digests_with_other_params(Method::DockerImageLs));
        let c = h.client("box4");
        for _ in 0..3 {
            let err = c.call::<DockerImageLs>(&NoParams {}).await.unwrap_err();
            assert!(
                matches!(err, crate::HlError::HelperSchemaMismatch { .. }),
                "{err:?}"
            );
        }
        assert_eq!(hellos(&h), 1);
    }

    /// `policy()` replaces the cached hello with the one it fetched, so an
    /// op refused against the old helper is cleared without a re-fetch.
    #[tokio::test]
    async fn policy_replaces_the_cached_hello() {
        let h = image_ls_helper(digests_with_other_params(Method::DockerImageLs));
        h.with_policy(policy(
            &[("docker", "/pool1/docker", true)],
            FsSection::default(),
        ));
        let c = h.client("box4");
        c.call::<DockerImageLs>(&NoParams {}).await.unwrap_err();
        h.with_op_digests(hlctrl_priv::proto::digest::op_digests().clone());
        c.policy().await.unwrap();
        let n = hellos(&h);
        c.call::<DockerImageLs>(&NoParams {}).await.unwrap();
        assert_eq!(hellos(&h), n, "the policy's hello cleared it");
    }

    /// `sync_policy` returns the digest and drops the cached policy, so the
    /// next `policy()` fetches it again even when the digest `meta.hello`
    /// reports did not move.
    #[tokio::test]
    async fn sync_policy_returns_the_digest_and_clears_the_cached_policy() {
        use hlctrl_priv::proto::ops::{PolicySync, PolicySyncResult};
        let h = FakeHelper::new();
        h.with_policy(policy(
            &[("docker", "/pool1/docker", true)],
            FsSection::default(),
        ));
        h.on::<PolicySync, _>(|NoParams {}| {
            Ok(PolicySyncResult {
                digest: "sha256:synced".into(),
            })
        });
        let c = h.client("box4");
        c.policy().await.unwrap();
        assert_eq!(h.calls_of(Method::MetaPolicyGet).len(), 1);
        assert_eq!(c.sync_policy().await.unwrap(), "sha256:synced");
        c.policy().await.unwrap();
        assert_eq!(
            h.calls_of(Method::MetaPolicyGet).len(),
            2,
            "the cache was cleared"
        );
    }

    /// A helper whose policy does not load serves only `meta.hello` and
    /// `policy.sync`: the client reads its (empty) digest and syncs without
    /// any policy fetch, and once the sync repaired the file the helper is
    /// served as usual over the same cached hello.
    #[tokio::test]
    async fn a_helper_with_a_broken_policy_is_recovered_by_policy_sync() {
        use hlctrl_priv::proto::ops::{PolicySync, PolicySyncResult};
        let h = FakeHelper::new();
        let mut good = policy(&[("docker", "/pool1/docker", true)], FsSection::default());
        good.digest = "sha256:good".into();
        h.with_policy(good);
        let fixer = h.clone();
        h.on::<PolicySync, _>(move |NoParams {}| {
            fixer.with_broken_policy("box4", false);
            Ok(PolicySyncResult {
                digest: "sha256:good".into(),
            })
        });
        h.with_broken_policy("box4", true);
        let c = h.client("box4");

        assert_eq!(c.policy_digest().await.unwrap(), "", "recovery hello");
        let hello = c.hello().await.unwrap();
        assert_eq!(hello.hello.ops, ["meta.hello", "policy.sync"]);
        assert!(hello.refusal(Method::PolicySync).is_none());
        // `meta.policy_get` is not served in recovery.
        assert!(c.policy().await.is_err());
        assert!(h.calls_of(Method::MetaPolicyGet).is_empty());

        assert_eq!(c.sync_policy().await.unwrap(), "sha256:good");
        assert_eq!(h.calls_of(Method::PolicySync).len(), 1);
        assert_eq!(c.policy_digest().await.unwrap(), "sha256:good");
        assert_eq!(c.policy().await.unwrap().digest(), "sha256:good");
    }

    /// A root run names a valid non-root peer; everyone else names itself.
    #[test]
    fn a_root_run_names_a_non_root_peer_uid() {
        assert_eq!(policy_peer_uid(1000), 1000);
        assert_eq!(policy_peer_uid(0), ROOT_RUN_PEER_UID);
        assert_ne!(ROOT_RUN_PEER_UID, 0);
        // Production validation is unchanged: 0 is still refused.
        let yaml = "version: 1\npeer_uid: 0\n";
        assert!(hlctrl_priv::policy::load::parse_policy(yaml).is_err());
    }

    fn tenant_of(project: &str) -> crate::priv_client::proto::Role {
        use hlctrl_priv::proto::role::{ProjectSet, Role};
        use hlctrl_priv::proto::types::ProjectName;
        Role::tenant(ProjectSet::one(ProjectName::parse(project).unwrap()))
    }

    /// The lifecycle reads: networks for the admin only, a project's
    /// volumes, and the labels asked for, scoped as the helper scopes them.
    #[tokio::test]
    async fn network_volume_and_label_reads() {
        use crate::priv_client::proto::Role;
        use hlctrl_priv::proto::docker_ops::{LabelKeys, NetworkRow, WellKnownLabel};
        use hlctrl_priv::proto::types::ProjectName;
        let h = FakeHelper::new();
        h.with_networks(vec![NetworkRow {
            name: "net-web".into(),
            ..NetworkRow::default()
        }]);
        h.with_volumes(&[("web", "web_data"), ("db", "db_data")]);
        h.with_container_labels(vec![
            (
                "web-1".into(),
                BTreeMap::from([
                    (WellKnownLabel::ComposeProject, "web".into()),
                    (WellKnownLabel::TraefikEnable, "true".into()),
                ]),
            ),
            (
                "db-1".into(),
                BTreeMap::from([(WellKnownLabel::ComposeProject, "db".into())]),
            ),
        ]);
        let c = h.priv_client("box4", "hlctrl");
        let web = ProjectName::parse("web").unwrap();

        let n = c.docker_networks(&Role::Admin).await.unwrap();
        assert_eq!(n.networks[0].name, "net-web");
        let err = c.docker_networks(&tenant_of("web")).await.unwrap_err();
        assert!(matches!(err, crate::HlError::Denied { .. }), "{err:?}");

        let v = c.docker_volumes(&web, &tenant_of("web")).await.unwrap();
        assert_eq!(v.volumes.len(), 1);
        assert_eq!(v.volumes[0].name, "web_data");
        assert!(c.docker_volumes(&web, &tenant_of("db")).await.is_err());

        let keys = LabelKeys::new(vec![WellKnownLabel::TraefikEnable]).unwrap();
        let all = c
            .docker_container_labels(keys.clone(), None, false, &Role::Admin)
            .await
            .unwrap();
        assert_eq!(all.containers.len(), 2);
        assert_eq!(all.containers[0].values["traefik.enable"], "true");
        assert!(all.containers[1].values.is_empty());
        let own = c
            .docker_container_labels(keys.clone(), Some(&web), true, &tenant_of("web"))
            .await
            .unwrap();
        assert_eq!(own.containers.len(), 1);
        assert!(
            c.docker_container_labels(keys, None, false, &tenant_of("web"))
                .await
                .is_err()
        );
        let calls = h.calls_of(Method::DockerContainerLabels);
        assert_eq!(calls[1].params["include_stopped"], true);
        assert_eq!(calls[1].params["project"], "web");
    }

    /// `docker_network_remove` sends the name, the expected project and the
    /// role; the fake refuses as the helper does.
    #[tokio::test]
    async fn network_remove_is_judged_as_the_helper_judges() {
        use crate::priv_client::proto::Role;
        use hlctrl_priv::proto::docker_ops::{NetworkMember, NetworkRow};
        use hlctrl_priv::proto::role::NetworkName;
        use hlctrl_priv::proto::types::ProjectName;
        let label = |p: &str| BTreeMap::from([("com.docker.compose.project".into(), p.into())]);
        let h = FakeHelper::new();
        h.with_network_remove(vec![
            NetworkRow {
                name: "net-web".into(),
                id: "1".repeat(64),
                labels: label("web"),
                ..NetworkRow::default()
            },
            NetworkRow {
                name: "net-busy".into(),
                labels: label("web"),
                members: vec![NetworkMember {
                    container: "web-1".into(),
                    ipv4: None,
                }],
                ..NetworkRow::default()
            },
        ]);
        let c = h.priv_client("box4", "hlctrl");
        let n = |s: &str| NetworkName::parse(s).unwrap();
        let web = ProjectName::parse("web").unwrap();
        let other = ProjectName::parse("other").unwrap();
        let done = c
            .docker_network_remove(&n("net-web"), Some(&web), &tenant_of("web"))
            .await
            .unwrap();
        assert_eq!(done.project.as_deref(), Some("web"));
        let calls = h.calls_of(Method::DockerNetworkRemove);
        assert_eq!(calls[0].params["expect_project"], "web");
        for (name, expect, role, what) in [
            ("bridge", None, Role::Admin, "denied"),
            ("net-gone", None, Role::Admin, "not_found"),
            ("net-web", Some(&other), Role::Admin, "conflict"),
            ("net-web", None, tenant_of("other"), "denied"),
            ("net-busy", None, Role::Admin, "conflict"),
        ] {
            let err = c
                .docker_network_remove(&n(name), expect, &role)
                .await
                .unwrap_err();
            let code = match err {
                crate::HlError::Denied { .. } => "denied",
                crate::HlError::NotFound { .. } => "not_found",
                crate::HlError::Helper { error, .. }
                    if error.kind == hlctrl_priv::proto::ErrorKind::Conflict =>
                {
                    "conflict"
                }
                e => panic!("{name}: {e:?}"),
            };
            assert_eq!(code, what, "{name}");
        }
    }

    /// `zfs_rename_keys` then `PrivSession::zfs_rename` in a session on
    /// those keys; outside one, or for a tenant, the fake refuses.
    #[tokio::test]
    async fn zfs_rename_runs_in_a_session_on_its_keys() {
        use crate::priv_client::proto::Role;
        use hlctrl_priv::proto::ops::{Holder, HolderTool};
        use hlctrl_priv::proto::zfs_ops::Dataset;
        let h = FakeHelper::new();
        h.with_zfs_rename();
        let c = h.priv_client("box4", "hlctrl");
        let from = Dataset::parse("tank/apps/old").unwrap();
        let to = Dataset::parse("tank/apps/new").unwrap();
        let keys = c.zfs_rename_keys(&from, &to, &Role::Admin).await.unwrap();
        assert!(keys.iter().any(|k| k.name == "tank/apps/new"));
        assert!(
            c.zfs_rename_keys(&from, &to, &tenant_of("old"))
                .await
                .is_err()
        );
        let holder = Holder {
            tool: HolderTool::Cli,
            op: "project.rename".into(),
            reason: None,
        };
        let mut s = c.session(keys, 0, holder).await.unwrap();
        let done = s.zfs_rename(&from, &to, &Role::Admin).await.unwrap();
        assert_eq!(done.to, "tank/apps/new");
        let calls = h.calls_of(Method::ZfsRename);
        assert!(calls[0].in_session);
    }

    /// The ref scan, the drift read and the secrets directory, through the
    /// typed client methods and the fake's answers.
    #[tokio::test]
    async fn ref_scan_drift_and_secret_dir() {
        use crate::priv_client::proto::Role;
        use hlctrl_priv::proto::docker_ops::{DriftContainer, DriftResult, DriftStatus};
        use hlctrl_priv::proto::host_ops::{
            Needle, NeedlePath, Needles, RefMatch, RefScanResult, RefScope, Scopes,
        };
        use hlctrl_priv::proto::types::ProjectName;
        let h = FakeHelper::new();
        h.with_ref_scan(RefScanResult {
            matches: vec![RefMatch {
                scope: RefScope::Cron,
                path: "/etc/cron.d/job".into(),
                line: 1,
                text: "x /srv/media".into(),
                needles: vec![0],
                managed: None,
            }],
            ..RefScanResult::default()
        });
        h.with_compose_drift(vec![(
            "web",
            DriftResult {
                containers: vec![DriftContainer {
                    service: "web".into(),
                    container: "web-web-1".into(),
                    status: DriftStatus::Stale,
                }],
                not_created: vec!["db".into()],
            },
        )]);
        h.with_secret_dir_ensure();
        let c = h.priv_client("box4", "hlctrl");
        let needles =
            Needles::new(vec![Needle::Path(NeedlePath::parse("/srv/media").unwrap())]).unwrap();
        let scopes = Scopes::new(vec![RefScope::Cron]).unwrap();
        let r = c
            .host_ref_scan(needles.clone(), scopes.clone(), &Role::Admin)
            .await
            .unwrap();
        assert_eq!(r.matches[0].path, "/etc/cron.d/job");
        let calls = h.calls_of(Method::HostRefScan);
        assert_eq!(calls[0].params["needles"][0]["path"], "/srv/media");
        assert!(
            c.host_ref_scan(needles, scopes, &tenant_of("web"))
                .await
                .is_err()
        );

        let web = ProjectName::parse("web").unwrap();
        let d = c.compose_drift(&web, &tenant_of("web")).await.unwrap();
        assert_eq!(d.containers[0].status, DriftStatus::Stale);
        assert!(c.compose_drift(&web, &tenant_of("db")).await.is_err());

        let first = c.secret_dir_ensure(&web, &Role::Admin).await.unwrap();
        assert!(first.created);
        let again = c.secret_dir_ensure(&web, &Role::Admin).await.unwrap();
        assert!(!again.created);
    }

    /// `secret.dir_ensure` against the real helper op over a tempdir:
    /// created at 0700 once, then left alone; a tenant only for its own
    /// project.
    #[tokio::test]
    async fn secret_dir_ensure_creates_the_directory_once() {
        use crate::priv_client::proto::Role;
        use hlctrl_priv::proto::types::ProjectName;
        use std::os::unix::fs::PermissionsExt;
        let Some(fx) = crate::files::testing::fixture(|_| {}) else {
            return;
        };
        let h = fx.helper();
        let c = h.priv_client("box4", "hlctrl");
        let app = ProjectName::parse("myapp").unwrap();
        let dir = fx
            .path()
            .join(crate::files::testing::APPS)
            .join("myapp/secrets");
        let r = c
            .secret_dir_ensure(&app, &tenant_of("myapp"))
            .await
            .unwrap();
        assert!(r.created);
        assert_eq!(r.path, dir.display().to_string());
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        let again = c.secret_dir_ensure(&app, &Role::Admin).await.unwrap();
        assert!(!again.created);
        let err = c
            .secret_dir_ensure(&app, &tenant_of("other"))
            .await
            .unwrap_err();
        assert!(matches!(err, crate::HlError::Denied { .. }), "{err:?}");
    }

    /// A session that has been closed has released its keys by the time the
    /// client moves on, as when each connection is its own helper process: the
    /// next session, on a key that sorts *before* the old one, is not an
    /// `order` violation against a key the old connection is still tearing
    /// down. The connection's server thread is joined when the client drops it.
    #[tokio::test]
    async fn a_closed_session_has_released_its_keys_before_the_next_opens() {
        use hlctrl_priv::proto::ops::{Holder, HolderTool, LockKey, LockKind, LockMode};
        let Some(fx) = crate::files::testing::fixture(|_| {}) else {
            return;
        };
        let c = fx.helper().client("box4");
        let key = |name: &str| LockKey {
            kind: LockKind::Project,
            name: name.into(),
            mode: LockMode::Ex,
        };
        let holder = || Holder {
            tool: HolderTool::Cli,
            op: "test".into(),
            reason: None,
        };
        // Other threads fork children all the while (as the rest of this
        // crate's tests do): a child holds a copy of every open fd until it
        // execs, so a lock file just closed can stay flocked for a moment.
        // Sessions therefore wait for their keys, as production callers do
        // (`WRITE_LOCK_WAIT_MS`); a wait cannot absorb an `order` violation.
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let spawners: Vec<_> = (0..2)
            .map(|_| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let _ = std::process::Command::new("true").status();
                    }
                })
            })
            .collect();
        for i in 0..300 {
            // "media" sorts after "films": a stale "media" key would refuse "films".
            let a = c
                .session(vec![key("media")], 5_000, holder())
                .await
                .unwrap_or_else(|e| panic!("round {i}: {e:?}"));
            drop(a);
            let b = c
                .session(vec![key("films")], 5_000, holder())
                .await
                .unwrap_or_else(|e| panic!("round {i}: {e:?}"));
            drop(b);
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for t in spawners {
            t.join().unwrap();
        }
    }

    #[tokio::test]
    #[should_panic(expected = "ctrl code ran a shell command")]
    async fn a_shell_command_is_a_test_failure() {
        let h = FakeHelper::new();
        let _ = h
            .run_remote("box4", "u", &RemoteCmd::new("true").unwrap())
            .await;
    }
}
