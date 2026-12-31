//! A ZFS node for the lifecycle tests of every edge: the helper's file ops
//! served by a real helper runtime over a tempdir, and the ZFS, sanoid,
//! docker and compose ops canned over one shared, mutable [`LabState`], so
//! a create makes a directory the next `.env` write lands in, a rename
//! moves it, a teardown removes it, and the compose verbs change the
//! containers and networks the next read sees.
//!
//! The node is [`NODE`]: a projects root `apps` at `<tmp>/apps` (dataset
//! [`APPS_DS`]), holding `traefik` (a plain directory, service `proxy`,
//! owning `net-traefik` and `net-rp-media`) and `media` (dataset
//! `tank/apps/media`, service `web` routed through `net-rp-media`, its own
//! `net-media`, a snapshot shared with its replica under [`REPLICA_PREFIX`],
//! and a sanoid section).
//!
//! [`Lab::with`] builds the same node on another inventory `filesystem`:
//! on `btrfs` both projects are subvolumes (with `.snapshots`), served by
//! canned `btrfs.*` ops and a `dir.rename` that moves the subvolume's
//! record with it; on `directory` they are plain directories and the
//! storage ops are the helper's real `dir.*`, `file.*` and `dir.rename`
//! over the tempdir. Neither has datasets, sanoid or a replica.

#![allow(clippy::unwrap_used, clippy::missing_panics_doc, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use hlctrl_priv::lock::KeySet;
use hlctrl_priv::proto::ErrorKind;
use hlctrl_priv::proto::HelperError;
use hlctrl_priv::proto::docker_ops::{
    BaselineForgetResult, ComposeBaselineForget, ComposeConfig, ComposeDiscover, ComposeDrift,
    ComposeLocate, ComposeRun, ComposeVerb, ConfigReport, ContainerDetail, ContainerLabelsResult,
    ContainerLabelsRow, ContainerRemoveKind, ContainerRemoveResult, ContainerRow, DetailMount,
    DetailNetwork, DetailState, DiscoverResult, DiscoveredProject, DockerContainerDetail,
    DockerContainerLabels, DockerContainerRemove, DockerNetworkRemove, DockerNetworks, DockerPs,
    DockerVolumeLs, DockerVolumeRemove, DockerVolumes, DriftContainer, DriftResult, DriftStatus,
    ExitResult, LocateResult, NetworkMember, NetworkRemoveResult, NetworkRow, NetworksResult,
    ProjectSource, PsFilter, StandardsFile, StandardsSources, VolumeDetail, VolumeLsResult,
    VolumeRemoveResult, VolumeUser, VolumesResult, WellKnownLabel,
};
use hlctrl_priv::proto::fs_ops::{SecretDirEnsure, SecretDirEnsureResult};
use hlctrl_priv::proto::host_ops::{HostRefScan, RefMatch, RefScanResult};
use hlctrl_priv::proto::ops::LockMode;
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::sanoid_ops::{
    ConfKey, ConfSection, SanoidChangeResult, SanoidGet, SanoidGetResult, SanoidRemove, SanoidSet,
};
use hlctrl_priv::proto::storage_ops::StorageIdentify;
use hlctrl_priv::proto::stream::Sha256Hex;
use hlctrl_priv::proto::types::{PathRef, ProjectName, RelPath, RootName, ServiceName};
use hlctrl_priv::proto::zfs_ops::Empty;
use hlctrl_priv::proto::zfs_ops::{
    DatasetRow, DatasetType, MountHoldersResult, MountRow, NfsdClients, NfsdClientsResult,
    NfsdUnlockFilesystem, Pool, PoolsResult, ProcMountHolders, ProcMounts, ProcMountsResult,
    SnapshotName, SnapshotRow, UnlockResult, ZfsCreate, ZfsCreateResult, ZfsDestroy,
    ZfsDestroyKeys, ZfsDestroyKeysResult, ZfsDestroyResult, ZfsGet, ZfsHolds, ZfsList,
    ZfsListResult, ZfsPools, ZfsRename, ZfsRenameKeys, ZfsRenameResult, ZfsResolvePath,
    ZfsResolvePathResult, ZfsShare, ZfsShareResult, ZfsSnapshot, ZfsSnapshotResult, ZfsSnapshots,
    ZfsSnapshotsResult, ZfsUnmount, ZfsUnshare, ZfsUnshareResult,
};
use serde_json::Value;

use super::compose_step::ComposeStep;
use crate::error::{HlError, Result};
pub use crate::fs::capability::Filesystem;
use crate::priv_client::testing::{FakeHelper, RuntimeFixture, role_holds, tenant_scope};

/// The node's name, and its ssh host.
pub const NODE: &str = "box4";
/// The projects root's dataset, mounted at `<tmp>/apps`.
pub const APPS_DS: &str = "tank/apps";
/// Where the node's replicas are (`standards.nodes.box4.replica`).
pub const REPLICA_PREFIX: &str = "tank/backup/syncoid";
/// The guid of the snapshot `media` and its replica share.
pub const SHARED_GUID: u64 = 101;

/// The traefik project's compose file.
pub const TRAEFIK_COMPOSE: &str = "name: traefik\n\nservices:\n  proxy:\n    \
     image: traefik:latest\n    restart: unless-stopped\n    networks:\n      - net-traefik\n      \
     - net-rp-media\n\nnetworks:\n  net-traefik:\n    name: net-traefik\n  net-rp-media:\n    \
     name: net-rp-media\n    internal: true\n";

/// `media`'s compose file: one service routed through `net-rp-media`.
pub const MEDIA_COMPOSE: &str = "name: media\n\nservices:\n  web:\n    image: nginx:latest\n    \
     networks:\n      net-media: {}\n      net-rp-media: {}\n\nnetworks:\n  net-media:\n    \
     name: net-media\n    internal: true\n  net-rp-media:\n    name: net-rp-media\n    \
     external: true\n";

/// One dataset of the node.
#[derive(Debug, Clone)]
pub struct Ds {
    /// Absolute; `None` for one never mounted (a replica).
    pub mountpoint: Option<String>,
    pub sharenfs: String,
    /// Mounted at `mountpoint` now (an unmount clears it).
    pub mounted: bool,
    /// `(snapshot name after the @, guid)`.
    pub snapshots: Vec<(String, u64)>,
    /// What the create set: `props`, `owner`, `group`, `mode`.
    pub created_with: Option<Value>,
}

impl Ds {
    fn at(mountpoint: Option<String>) -> Self {
        Self {
            mounted: mountpoint.is_some(),
            mountpoint,
            sharenfs: "off".into(),
            snapshots: Vec::new(),
            created_with: None,
        }
    }
}

/// One container.
#[derive(Debug, Clone)]
pub struct Ctr {
    pub name: String,
    pub project: String,
    pub service: String,
    pub running: bool,
    /// Every label beyond the compose project and service.
    pub labels: BTreeMap<String, String>,
}

/// One docker volume.
#[derive(Debug, Clone)]
pub struct LabVolume {
    pub name: String,
    /// Its compose project label.
    pub project: String,
    /// The containers that mount it (those still present count).
    pub users: Vec<String>,
}

/// Everything the canned ops read and change.
#[derive(Debug, Default)]
pub struct LabState {
    pub datasets: BTreeMap<String, Ds>,
    /// `(snapshot, tag)`: user holds.
    pub holds: Vec<(String, String)>,
    /// Section name to its keys, in order.
    pub sanoid: BTreeMap<String, Vec<(String, String)>>,
    pub networks: Vec<NetworkRow>,
    pub containers: Vec<Ctr>,
    pub ref_matches: Vec<RefMatch>,
    /// Every compose run: project, verb, services.
    pub compose: Vec<(String, ComposeVerb, Vec<String>)>,
    /// Verbs whose next runs fail (exit 1).
    pub fail_compose: Vec<ComposeVerb>,
    /// Containers `compose.drift` reports stale.
    pub stale: BTreeSet<String>,
    /// Projects compose cannot render (`compose.config` reports `ok:
    /// false` for the project as it stands).
    pub unrenderable: BTreeSet<String>,
    /// btrfs: each subvolume by absolute path, with its id and UUID.
    pub subvolumes: BTreeMap<String, (u64, String)>,
    /// btrfs: the `pre-` snapshots, by absolute path.
    pub btrfs_snapshots: BTreeSet<String>,
    /// btrfs: blockers a subvolume's delete preflight reports beyond its
    /// compose files and snapshots (a holder outside the project).
    pub btrfs_holders: BTreeMap<String, Vec<hlctrl_priv::proto::btrfs_ops::BtrfsBlocker>>,
    /// The processes every holder scan and btrfs preflight could not inspect.
    pub uninspected: Vec<hlctrl_priv::proto::zfs_ops::UninspectedProcess>,
    /// btrfs: blockers that appear when the lifecycle's first compose run
    /// happens (after its plan was made), by subvolume path.
    pub late_holders: Vec<(String, hlctrl_priv::proto::btrfs_ops::BtrfsBlocker)>,
    /// btrfs: snapshots (any name) created under a subvolume's `.snapshots`
    /// when the lifecycle's first compose run happens, by absolute path.
    pub late_snapshots: Vec<String>,
    /// btrfs: `btrfs.subvolume_delete` fails (an I/O error after the
    /// preflight passed).
    pub fail_subvolume_delete: bool,
    /// Items every render of a candidate compose file reports (with its
    /// service, `new`), as the helper reports what no baseline holds.
    pub candidate_items: Vec<hlctrl_priv::proto::docker_ops::RenderItem>,
    /// Refusals every render of a candidate reports for a tenant role.
    pub candidate_refusals: Vec<hlctrl_priv::proto::docker_ops::BindViolation>,
    /// Docker volumes (`docker.volume_ls`, `docker.volume_remove`).
    pub volumes: Vec<LabVolume>,
    /// `(container, network)`: what a stopped container is configured to
    /// join. A network row's `members` hold the running ones only, as
    /// `docker network inspect` does.
    pub stopped_networks: Vec<(String, String)>,
    /// Networks a `down` leaves in place.
    pub down_keeps: Vec<String>,
    /// `docker.volume_remove` answers success and keeps the volume.
    pub sticky_volumes: bool,
    /// Every `compose.baseline_forget` the admin made: project and the lock
    /// unit (`dir`) it named.
    pub baseline_forgotten: Vec<(String, Option<String>)>,
    /// `compose.baseline_forget` fails (the node's helper is too old, or its
    /// baseline directory is untrusted).
    pub fail_baseline_forget: bool,
    /// Every `sanoid.remove` fails.
    pub fail_sanoid_remove: bool,
    next_guid: u64,
}

impl LabState {
    fn guid(&mut self) -> u64 {
        self.next_guid += 1;
        1000 + self.next_guid
    }

    /// The sanoid configuration as text: what its digest is of.
    fn sanoid_text(&self) -> String {
        let mut out = String::new();
        for (name, keys) in &self.sanoid {
            out.push_str(&format!("[{name}]\n"));
            for (k, v) in keys {
                out.push_str(&format!("{k} = {v}\n"));
            }
        }
        out
    }

    fn sanoid_sha(&self) -> Sha256Hex {
        Sha256Hex::of(self.sanoid_text().as_bytes())
    }

    /// The datasets at or below `root`.
    fn within<'a>(&'a self, root: &'a str) -> impl Iterator<Item = (&'a String, &'a Ds)> + 'a {
        let prefix = format!("{root}/");
        self.datasets
            .iter()
            .filter(move |(n, _)| *n == root || n.starts_with(&prefix))
    }

    /// The dataset whose mountpoint holds `abs` most closely.
    fn owner_of(&self, abs: &str) -> Option<(&String, &Ds)> {
        self.datasets
            .iter()
            .filter(|(_, d)| {
                d.mountpoint
                    .as_deref()
                    .is_some_and(|m| abs == m || abs.starts_with(&format!("{m}/")))
            })
            .max_by_key(|(_, d)| d.mountpoint.as_ref().map_or(0, String::len))
    }

    /// What a compose verb does to the containers and networks.
    fn apply(&mut self, root: &Path, project: &str, verb: ComposeVerb, services: &[String]) {
        let picked = |c: &Ctr| {
            c.project == project && (services.is_empty() || services.contains(&c.service))
        };
        match verb {
            ComposeVerb::Down | ComposeVerb::Rmi => {
                self.containers.retain(|c| c.project != project);
                for n in &mut self.networks {
                    n.members
                        .retain(|m| !m.container.starts_with(&format!("{project}-")));
                }
                let keeps = &self.down_keeps;
                self.networks.retain(|n| {
                    n.compose_project() != Some(project)
                        || !n.members.is_empty()
                        || keeps.contains(&n.name)
                });
            }
            ComposeVerb::Stop => self
                .containers
                .iter_mut()
                .filter(|c| picked(c))
                .for_each(|c| c.running = false),
            ComposeVerb::Rm => {
                let gone: BTreeSet<String> = self
                    .containers
                    .iter()
                    .filter(|c| picked(c) && !c.running)
                    .map(|c| c.name.clone())
                    .collect();
                self.containers.retain(|c| !gone.contains(&c.name));
                for n in &mut self.networks {
                    n.members.retain(|m| !gone.contains(&m.container));
                }
            }
            ComposeVerb::Up => {
                let dir = project_dir(root, project);
                let text = dir
                    .as_ref()
                    .and_then(|d| std::fs::read_to_string(d.join("compose.yaml")).ok())
                    .unwrap_or_default();
                let mut yaml: hlctrl_priv::yaml::Value =
                    hlctrl_priv::yaml::value(&text).unwrap_or_default();
                // The service can live in an included fragment, which compose
                // reads with the main file. A file the include names but that
                // is not there is left out: this is the state change, and the
                // render is where that is reported.
                if let Some(d) = dir {
                    let _ = merge_includes(&d, &mut yaml);
                }
                // Every network the file declares with a `name:` and not
                // external is created, labelled with the project.
                if let Some(nets) = yaml.get("networks").and_then(|n| n.as_mapping()) {
                    for (_, spec) in nets {
                        let external = spec
                            .get("external")
                            .and_then(hlctrl_priv::yaml::Value::as_bool)
                            .unwrap_or(false);
                        let Some(name) = spec.get("name").and_then(|n| n.as_str()) else {
                            continue;
                        };
                        if external || self.networks.iter().any(|n| n.name == name) {
                            continue;
                        }
                        let internal = spec
                            .get("internal")
                            .and_then(hlctrl_priv::yaml::Value::as_bool)
                            .unwrap_or(false);
                        self.networks.push(network(name, project, internal, &[]));
                    }
                }
                let declared: Vec<String> = yaml
                    .get("services")
                    .and_then(|s| s.as_mapping())
                    .map(|m| {
                        m.keys()
                            .filter_map(|k| k.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                for s in declared
                    .iter()
                    .filter(|s| services.is_empty() || services.contains(s))
                {
                    let name = format!("{project}-{s}");
                    match self.containers.iter_mut().find(|c| c.name == name) {
                        Some(c) => c.running = true,
                        None => self.containers.push(Ctr {
                            name: name.clone(),
                            project: project.to_string(),
                            service: s.clone(),
                            running: true,
                            labels: BTreeMap::new(),
                        }),
                    }
                    // The container is (re)created on exactly the networks
                    // its service names.
                    let on = service_networks(&yaml, s);
                    for n in &mut self.networks {
                        n.members.retain(|m| m.container != name);
                        if on.contains(&n.name) {
                            n.members.push(NetworkMember {
                                container: name.clone(),
                                ipv4: None,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// A network row labelled with `project`.
pub fn network(name: &str, project: &str, internal: bool, members: &[&str]) -> NetworkRow {
    NetworkRow {
        name: name.into(),
        id: format!("{:0>64}", name.len()),
        driver: "bridge".into(),
        internal,
        subnets: vec![],
        labels: [(
            WellKnownLabel::ComposeProject.as_str().to_string(),
            project.to_string(),
        )]
        .into(),
        members: members
            .iter()
            .map(|m| NetworkMember {
                container: (*m).into(),
                ipv4: None,
            })
            .collect(),
        members_truncated: false,
    }
}

fn not_found(what: impl Into<String>) -> HelperError {
    let what = what.into();
    HelperError::new(ErrorKind::NotFound, format!("{what} does not exist")).with("target", what)
}

/// The lab node.
pub struct Lab {
    pub fx: RuntimeFixture,
    pub h: FakeHelper,
    pub state: Arc<Mutex<LabState>>,
    /// The inventory `filesystem` it is built as.
    pub fs: Filesystem,
}

impl Lab {
    /// The ZFS node, or `None` where the helper runtime cannot run (see
    /// [`RuntimeFixture::new`]).
    pub fn new() -> Option<Self> {
        Self::with(Filesystem::Zfs)
    }

    /// The node on `fs` (see the module docs).
    pub fn with(fs: Filesystem) -> Option<Self> {
        Self::with_blocks(fs, &[], &[])
    }

    /// The node on `fs` whose policy also has these `fs.block_paths`
    /// (relative to `<tmp>/apps`) and `fs.block_datasets` entries.
    pub fn with_blocks(
        fs: Filesystem,
        block_paths: &[&str],
        block_datasets: &[&str],
    ) -> Option<Self> {
        let mut blocks = String::new();
        if !block_paths.is_empty() {
            blocks.push_str("  block_paths:\n");
            for p in block_paths {
                blocks.push_str(&format!("    - \"{{root}}/apps/{p}\"\n"));
            }
        }
        if !block_datasets.is_empty() {
            blocks.push_str("  block_datasets:\n");
            for d in block_datasets {
                blocks.push_str(&format!("    - \"{d}\"\n"));
            }
        }
        let fx = RuntimeFixture::new(
            |t| {
                let apps = t.join("apps");
                std::fs::create_dir_all(apps.join("traefik")).unwrap();
                if fs == Filesystem::Btrfs {
                    for p in ["traefik", "media"] {
                        std::fs::create_dir_all(apps.join(p).join(".snapshots")).unwrap();
                    }
                }
                std::fs::write(apps.join("traefik/compose.yaml"), TRAEFIK_COMPOSE).unwrap();
                std::fs::create_dir_all(apps.join("media/secrets")).unwrap();
                std::fs::write(apps.join("media/compose.yaml"), MEDIA_COMPOSE).unwrap();
                std::fs::write(
                    apps.join("media/.env"),
                    format!("PROJECT_BASE_PATH={}\n", apps.join("media").display()),
                )
                .unwrap();
            },
            &format!(
                "roots:\n  apps:\n    path: \"{{root}}/apps\"\n    projects: true\n\
                 fs:\n  allow_paths:\n    - \"{{root}}/apps/**\"\n  allow_datasets:\n    \
                 - \"tank/apps/**\"\n{blocks}"
            ),
        )?;
        let apps = fx.path().join("apps").display().to_string();
        let mut st = LabState::default();
        if fs == Filesystem::Btrfs {
            for (i, p) in ["traefik", "media"].iter().enumerate() {
                st.subvolumes
                    .insert(format!("{apps}/{p}"), (256 + i as u64, format!("uuid-{p}")));
            }
        }
        st.datasets.insert("tank".into(), Ds::at(None));
        st.datasets
            .insert(APPS_DS.into(), Ds::at(Some(apps.clone())));
        let mut media = Ds::at(Some(format!("{apps}/media")));
        media.snapshots.push(("daily".into(), SHARED_GUID));
        st.datasets.insert("tank/apps/media".into(), media);
        for d in ["tank/backup", REPLICA_PREFIX, "tank/backup/syncoid/tank"] {
            st.datasets.insert(d.into(), Ds::at(None));
        }
        st.datasets
            .insert(format!("{REPLICA_PREFIX}/tank/apps"), Ds::at(None));
        let mut replica = Ds::at(None);
        replica.snapshots.push(("daily".into(), SHARED_GUID));
        st.datasets
            .insert(format!("{REPLICA_PREFIX}/tank/apps/media"), replica);
        st.sanoid.insert(
            "tank/apps/media".into(),
            vec![("use_template".into(), "docker".into())],
        );
        st.networks = vec![
            network("net-traefik", "traefik", false, &["traefik-proxy"]),
            network(
                "net-rp-media",
                "traefik",
                true,
                &["traefik-proxy", "media-web"],
            ),
            network("net-media", "media", true, &["media-web"]),
        ];
        st.containers = vec![
            Ctr {
                name: "traefik-proxy".into(),
                project: "traefik".into(),
                service: "proxy".into(),
                running: true,
                labels: BTreeMap::new(),
            },
            Ctr {
                name: "media-web".into(),
                project: "media".into(),
                service: "web".into(),
                running: true,
                labels: [
                    ("traefik.enable".into(), "true".into()),
                    ("traefik.docker.network".into(), "net-rp-media".into()),
                ]
                .into(),
            },
        ];
        if fs != Filesystem::Zfs {
            st.datasets.clear();
            st.sanoid.clear();
        }
        let lab = Self {
            h: fx.helper(),
            fx,
            state: Arc::new(Mutex::new(st)),
            fs,
        };
        lab.register();
        if fs == Filesystem::Btrfs {
            lab.register_btrfs();
        }
        Some(lab)
    }

    /// Make compose fail to render `project` as it stands.
    pub fn unrenderable(&self, project: &str) {
        self.st().unrenderable.insert(project.to_string());
    }

    /// `<tmp>/apps`.
    pub fn apps(&self) -> PathBuf {
        self.fx.path().join("apps")
    }

    /// The inventory text of the node (`filesystem: zfs`, a `lan_ip`).
    pub fn inventory_yaml(&self) -> String {
        format!(
            "nodes:\n    {NODE}:\n        ssh_host: {NODE}\n        ssh_user: admin\n        \
             docker_root: {}\n        filesystem: {}\n        lan_ip: 192.168.1.10\n        \
             enabled: true\n",
            self.apps().display(),
            self.fs.as_str()
        )
    }

    pub fn inventory(&self) -> crate::inventory::Inventory {
        crate::inventory::Inventory::from_str(&self.inventory_yaml()).unwrap()
    }

    /// The `standards` section of `server.yaml` that names traefik and the
    /// node's lifecycle keys.
    pub const STANDARDS_YAML: &'static str = "standards:\n  enabled: true\n  \
         traefik_project: traefik\n  nodes:\n    box4:\n      traefik_service: proxy\n      \
         egress:\n        net-internet: traefik\n      datasets:\n        \
         props: {compression: lz4, atime: \"off\"}\n        sanoid_template: docker\n      \
         replica: {node: box4, prefix: tank/backup/syncoid}\n";

    pub fn standards() -> crate::standards::StandardsConfig {
        crate::standards::StandardsConfig::from_server_yaml(Self::STANDARDS_YAML)
            .unwrap()
            .unwrap()
    }

    /// Lock the state.
    pub fn st(&self) -> std::sync::MutexGuard<'_, LabState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A [`ComposeStep`] over the same state, for code that runs compose
    /// verbs without the helper (core's tests).
    pub fn compose(&self) -> LabCompose {
        LabCompose {
            state: self.state.clone(),
            root: self.apps(),
        }
    }

    /// A user hold `tag` on `snapshot` (`dataset@snap`), which a destroy
    /// refuses until it is released.
    pub fn hold(&self, snapshot: &str, tag: &str) {
        self.st().holds.push((snapshot.into(), tag.into()));
    }

    /// A host reference to `path` in a systemd unit.
    pub fn unit_naming(&self, unit: &str, path: &str) {
        use hlctrl_priv::proto::host_ops::RefScope;
        self.st().ref_matches.push(RefMatch {
            scope: RefScope::SystemdUnits,
            path: format!("/etc/systemd/system/{unit}"),
            line: 3,
            text: format!("ExecStart={path}/run.sh"),
            needles: vec![0],
            managed: None,
        });
    }

    /// Every later real (not dry-run) `zfs.destroy` fails.
    pub fn fail_destroys(&self) {
        let state = self.state.clone();
        let root = self.apps();
        self.h.on::<ZfsDestroy, _>(move |p| {
            if p.dry_run {
                return destroy(&state, &root, &p.dataset.to_string(), true);
            }
            Err(HelperError::new(
                ErrorKind::Internal,
                "zfs destroy failed (test)",
            ))
        });
    }

    fn register(&self) {
        let h = &self.h;
        let state = self.state.clone();
        let root = self.apps();
        let apps_root = RootName::parse("apps").unwrap();

        // ZFS.
        h.on::<ZfsPools, _>(|_| {
            Ok(PoolsResult {
                pools: vec![Pool {
                    name: "tank".into(),
                    size: 100,
                    alloc: 50,
                    free: 50,
                    capacity: 50,
                    health: "ONLINE".into(),
                    fragmentation: Some(3),
                }],
                hidden: 0,
            })
        });
        {
            let (state, root) = (state.clone(), root.clone());
            h.on::<ZfsResolvePath, _>(move |p| {
                let abs = abs_of(&root, &p.path);
                if !Path::new(&abs).exists() {
                    return Err(not_found(abs));
                }
                let st = state.lock().unwrap();
                let (name, ds) = st.owner_of(&abs).ok_or_else(|| not_found(abs.clone()))?;
                Ok(ZfsResolvePathResult {
                    dataset: Some(hlctrl_priv::proto::zfs_ops::Dataset::parse(name).unwrap()),
                    snapshot: None,
                    mountpoint: ds.mountpoint.clone(),
                })
            });
        }
        {
            // `storage.identify` as the helper answers it, from the tempdir
            // and the state: no policy and no role. The dataset is the one
            // whose mountpoint holds the path most closely (ZFS), the
            // subvolume record the one at the path (btrfs).
            let (state, fs) = (state.clone(), self.fs);
            h.on::<StorageIdentify, _>(move |p| Ok(identity_of(&state, fs, &p.path.to_string())));
        }
        {
            let state = state.clone();
            h.on::<ZfsList, _>(move |p| {
                let st = state.lock().unwrap();
                let root = p.root.to_string();
                let rows: Vec<DatasetRow> = st
                    .within(&root)
                    .map(|(n, d)| DatasetRow {
                        name: n.clone(),
                        kind: Some(DatasetType::Filesystem),
                        used: Some(1),
                        refer: Some(1),
                        mountpoint: Some(d.mountpoint.clone().unwrap_or_else(|| "none".into())),
                        mounted: Some(d.mounted),
                        sharenfs: Some(d.sharenfs.clone()),
                        ..DatasetRow::default()
                    })
                    .collect();
                if rows.is_empty() {
                    return Err(not_found(root));
                }
                Ok(ZfsListResult { rows, hidden: 0 })
            });
        }
        {
            let state = state.clone();
            h.on::<ZfsGet, _>(move |p| {
                let st = state.lock().unwrap();
                let name = p.dataset.to_string();
                let d = st
                    .datasets
                    .get(&name)
                    .ok_or_else(|| not_found(name.clone()))?;
                Ok(p.props
                    .iter()
                    .map(|prop| {
                        let value = match prop.as_str() {
                            "type" => "filesystem".to_string(),
                            "sharenfs" => d.sharenfs.clone(),
                            "mountpoint" => d.mountpoint.clone().unwrap_or_else(|| "none".into()),
                            "mounted" => if d.mountpoint.is_some() { "yes" } else { "no" }.into(),
                            _ => "-".to_string(),
                        };
                        (
                            prop.as_str().to_string(),
                            hlctrl_priv::proto::zfs_ops::PropValue {
                                value,
                                source: "local".into(),
                            },
                        )
                    })
                    .collect())
            });
        }
        {
            let state = state.clone();
            h.on::<ZfsSnapshots, _>(move |p| {
                let st = state.lock().unwrap();
                let root = p.root.to_string();
                if !st.datasets.contains_key(&root) {
                    return Err(not_found(root));
                }
                let snapshots = st
                    .within(&root)
                    .filter(|(n, _)| p.recursive || **n == root)
                    .flat_map(|(n, d)| {
                        d.snapshots
                            .iter()
                            .map(move |(s, g)| (format!("{n}@{s}"), *g))
                    })
                    .map(|(name, guid)| SnapshotRow {
                        userrefs: st.holds.iter().filter(|(s, _)| *s == name).count() as u64,
                        name: SnapshotName::parse(&name).unwrap(),
                        clones: vec![],
                        clones_hidden: 0,
                        creation: 1,
                        createtxg: guid,
                        guid: Some(guid),
                    })
                    .collect();
                Ok(ZfsSnapshotsResult {
                    snapshots,
                    hidden: 0,
                })
            });
        }
        {
            let state = state.clone();
            h.on::<ZfsHolds, _>(move |p| {
                let st = state.lock().unwrap();
                Ok(p.snapshots
                    .iter()
                    .flat_map(|s| {
                        st.holds
                            .iter()
                            .filter(move |(n, _)| *n == s.to_string())
                            .map(|(n, t)| hlctrl_priv::proto::zfs_ops::HoldRow {
                                snapshot: SnapshotName::parse(n).unwrap(),
                                tag: t.clone(),
                                timestamp: "t".into(),
                            })
                    })
                    .collect())
            });
        }
        {
            let state = state.clone();
            h.on::<hlctrl_priv::proto::zfs_ops::ZfsReleaseHold, _>(move |p| {
                let v = serde_json::to_value(&p).unwrap();
                let snap = v["snapshot"].as_str().unwrap_or_default().to_string();
                let tag = v["tag"].as_str().unwrap_or_default().to_string();
                state
                    .lock()
                    .unwrap()
                    .holds
                    .retain(|(s, t)| !(*s == snap && *t == tag));
                Ok(Empty {})
            });
        }
        {
            let state = state.clone();
            h.on::<ZfsCreate, _>(move |p| {
                let mut st = state.lock().unwrap();
                let name = p.dataset.to_string();
                if st.datasets.contains_key(&name) {
                    return Err(HelperError::new(
                        ErrorKind::Conflict,
                        format!("{name} exists"),
                    ));
                }
                let (parent, leaf) = name.rsplit_once('/').unwrap();
                let parent_mp = st
                    .datasets
                    .get(parent)
                    .ok_or_else(|| not_found(parent))?
                    .mountpoint
                    .clone();
                let mp = parent_mp.map(|m| format!("{m}/{leaf}"));
                if let Some(m) = &mp {
                    std::fs::create_dir_all(m).unwrap();
                }
                let mut ds = Ds::at(mp.clone());
                ds.created_with = Some(serde_json::json!({
                    "props": p.props.iter().map(|(k, v)| (serde_json::to_value(k).unwrap().as_str().unwrap_or_default().to_string(), v.clone())).collect::<BTreeMap<_, _>>(),
                    "owner": serde_json::to_value(p.owner.clone()).unwrap(),
                    "mode": serde_json::to_value(p.mode).unwrap(),
                }));
                st.datasets.insert(name, ds);
                Ok(ZfsCreateResult {
                    dataset: p.dataset.clone(),
                    mountpoint: mp,
                    after: None,
                    warnings: vec![],
                })
            });
        }
        {
            let state = state.clone();
            h.on::<ZfsSnapshot, _>(move |p| {
                let mut st = state.lock().unwrap();
                let name = p.dataset.to_string();
                let slug = serde_json::to_value(&p.slug).unwrap();
                let snap = format!("pre-{}-{}", slug.as_str().unwrap_or("x"), st.next_guid);
                let guid = st.guid();
                st.datasets
                    .get_mut(&name)
                    .ok_or_else(|| not_found(name.clone()))?
                    .snapshots
                    .push((snap.clone(), guid));
                Ok(ZfsSnapshotResult {
                    snapshot: SnapshotName::parse(&format!("{name}@{snap}")).unwrap(),
                })
            });
        }
        {
            let (state, root) = (state.clone(), root.clone());
            h.on::<ZfsDestroy, _>(move |p| {
                destroy(&state, &root, &p.dataset.to_string(), p.dry_run)
            });
        }
        h.on::<ZfsDestroyKeys, _>(|p| {
            Ok(ZfsDestroyKeysResult {
                keys: KeySet::dataset(p.dataset.name(), LockMode::Ex).to_wire(),
            })
        });
        {
            let state = state.clone();
            h.on::<ZfsUnmount, _>(move |p| {
                if let Some(d) = state
                    .lock()
                    .unwrap()
                    .datasets
                    .get_mut(&p.dataset.to_string())
                {
                    d.mounted = false;
                }
                Ok(Empty {})
            });
        }
        h.on::<ZfsRenameKeys, _>(|p| {
            let mut keys = KeySet::dataset(p.from.name(), LockMode::Ex);
            keys.extend(&KeySet::dataset(p.to.name(), LockMode::Ex));
            Ok(ZfsDestroyKeysResult {
                keys: keys.to_wire(),
            })
        });
        {
            let state = state.clone();
            h.on_ctx::<ZfsRename, _>(move |ctx, p| {
                if ctx.session().is_none() {
                    return Err(HelperError::new(
                        ErrorKind::LockViolation,
                        "zfs.rename must run in a session",
                    )
                    .with("reason", "not_held"));
                }
                let (from, to) = (p.from.to_string(), p.to.to_string());
                let mut st = state.lock().unwrap();
                if !st.datasets.contains_key(&from) {
                    return Err(not_found(from));
                }
                let moved: Vec<(String, Ds)> = st
                    .within(&from)
                    .map(|(n, d)| (n.clone(), d.clone()))
                    .collect();
                let before = st.datasets[&from].mountpoint.clone();
                let leaf = to.rsplit('/').next().unwrap_or_default().to_string();
                let after = before
                    .as_ref()
                    .and_then(|m| m.rsplit_once('/'))
                    .map(|(base, _)| format!("{base}/{leaf}"));
                if let (Some(b), Some(a)) = (&before, &after) {
                    std::fs::rename(b, a).unwrap();
                }
                for (n, mut d) in moved {
                    st.datasets.remove(&n);
                    if let (Some(b), Some(a), Some(m)) = (&before, &after, &d.mountpoint) {
                        d.mountpoint = Some(format!("{a}{}", &m[b.len()..]));
                    }
                    st.datasets.insert(format!("{to}{}", &n[from.len()..]), d);
                }
                Ok(ZfsRenameResult {
                    from,
                    to,
                    mountpoint_before: before,
                    mountpoint_after: after,
                })
            });
        }
        {
            let state = state.clone();
            h.on::<ZfsShare, _>(move |p| {
                let mut st = state.lock().unwrap();
                let d = st
                    .datasets
                    .get_mut(&p.dataset.to_string())
                    .ok_or_else(|| not_found(p.dataset.to_string()))?;
                Ok(ZfsShareResult {
                    sharenfs: d.sharenfs.clone(),
                })
            });
        }
        {
            let state = state.clone();
            h.on::<ZfsUnshare, _>(move |p| {
                let st = state.lock().unwrap();
                let d = st
                    .datasets
                    .get(&p.dataset.to_string())
                    .ok_or_else(|| not_found(p.dataset.to_string()))?;
                Ok(ZfsUnshareResult {
                    previous_sharenfs: d.sharenfs.clone(),
                })
            });
        }
        h.on::<NfsdUnlockFilesystem, _>(|_| Ok(UnlockResult { unlocked: vec![] }));
        h.on::<NfsdClients, _>(|_| {
            Ok(NfsdClientsResult {
                available: true,
                clients: vec![],
            })
        });
        {
            let state = state.clone();
            h.on::<ProcMounts, _>(move |_| {
                let st = state.lock().unwrap();
                let mounts = st
                    .datasets
                    .iter()
                    .filter(|(_, d)| d.mounted)
                    .filter_map(|(n, d)| d.mountpoint.clone().map(|m| (n, m)))
                    .enumerate()
                    .map(|(i, (n, m))| MountRow {
                        mount_id: 40 + i as u64,
                        dev: format!("0:{}", 200 + i),
                        root: "/".into(),
                        mount_point: m,
                        fs_type: "zfs".into(),
                        source: n.clone(),
                        covered: false,
                        unit: None,
                    })
                    .collect();
                Ok(ProcMountsResult { mounts, hidden: 0 })
            });
        }
        {
            let state = state.clone();
            h.on::<ProcMountHolders, _>(move |_| {
                Ok(MountHoldersResult {
                    holders: vec![],
                    containers_known: true,
                    truncated: false,
                    overlays: vec![],
                    host_peers: Some(vec![]),
                    uninspected: state.lock().unwrap().uninspected.clone(),
                })
            });
        }

        // Sanoid.
        {
            let state = state.clone();
            h.on::<SanoidGet, _>(move |_| {
                let st = state.lock().unwrap();
                Ok(SanoidGetResult {
                    sha256: st.sanoid_sha(),
                    sections: st
                        .sanoid
                        .iter()
                        .map(|(n, keys)| ConfSection {
                            name: n.clone(),
                            keys: keys
                                .iter()
                                .map(|(k, v)| ConfKey {
                                    key: k.clone(),
                                    value: v.clone(),
                                })
                                .collect(),
                        })
                        .collect(),
                    templates: vec![],
                    effective: None,
                })
            });
        }
        {
            let state = state.clone();
            h.on::<SanoidSet, _>(move |p| {
                let mut st = state.lock().unwrap();
                let before = st.sanoid_sha();
                if before != p.expected_sha256 {
                    return Err(HelperError::new(ErrorKind::Conflict, "sanoid.conf changed")
                        .with("reason", "stale"));
                }
                let mut keys = Vec::new();
                if let Some(t) = &p.use_template {
                    let names: Vec<String> = t
                        .iter()
                        .map(|n| {
                            serde_json::to_value(n)
                                .unwrap()
                                .as_str()
                                .unwrap()
                                .to_string()
                        })
                        .collect();
                    keys.push(("use_template".to_string(), names.join(",")));
                }
                let before_text = st.sanoid_text();
                st.sanoid.insert(p.dataset.to_string(), keys);
                Ok(change(before, before_text, &st))
            });
        }
        {
            let state = state.clone();
            h.on::<SanoidRemove, _>(move |p| {
                let mut st = state.lock().unwrap();
                if st.fail_sanoid_remove {
                    return Err(HelperError::new(
                        ErrorKind::Internal,
                        "sanoid remove failed (test)",
                    ));
                }
                let before = st.sanoid_sha();
                if before != p.expected_sha256 {
                    return Err(HelperError::new(ErrorKind::Conflict, "sanoid.conf changed")
                        .with("reason", "stale"));
                }
                let before_text = st.sanoid_text();
                st.sanoid
                    .remove(&p.dataset.to_string())
                    .ok_or_else(|| not_found(p.dataset.to_string()))?;
                Ok(change(before, before_text, &st))
            });
        }

        // Docker.
        {
            let state = state.clone();
            h.on::<DockerNetworks, _>(move |p| match p.role {
                Role::Admin => Ok(NetworksResult {
                    networks: state.lock().unwrap().networks.clone(),
                    truncated: false,
                }),
                Role::Tenant(_) => Err(tenant_scope("docker.networks")),
            });
        }
        {
            let state = state.clone();
            h.on::<DockerNetworkRemove, _>(move |p| {
                let mut st = state.lock().unwrap();
                let name = p.name.as_str().to_string();
                let i = st
                    .networks
                    .iter()
                    .position(|n| n.name == name)
                    .ok_or_else(|| not_found(name.clone()))?;
                let row = st.networks[i].clone();
                if let Some(expect) = &p.expect_project
                    && row.compose_project() != Some(expect.as_str())
                {
                    return Err(HelperError::new(ErrorKind::Conflict, "project mismatch")
                        .with("reason", "project_mismatch")
                        .with("target", name));
                }
                if !row.members.is_empty() {
                    let containers: Vec<&str> =
                        row.members.iter().map(|m| m.container.as_str()).collect();
                    return Err(HelperError::new(ErrorKind::Conflict, "in use")
                        .with("reason", "in_use")
                        .with("target", name.as_str())
                        .with("containers", containers));
                }
                st.networks.remove(i);
                Ok(NetworkRemoveResult {
                    name: row.name.clone(),
                    id: row.id.clone(),
                    project: row.compose_project().map(str::to_string),
                })
            });
        }
        {
            let state = state.clone();
            h.on::<DockerContainerDetail, _>(move |p| {
                let st = state.lock().unwrap();
                let name = p.container.as_str();
                let c = st
                    .containers
                    .iter()
                    .find(|c| c.name == name)
                    .ok_or_else(|| not_found(name))?;
                let project = ProjectName::parse(&c.project).map_err(|_| not_found(&c.project))?;
                if !role_holds(&p.role, &project) {
                    return Err(tenant_scope(&c.project));
                }
                let networks = st
                    .networks
                    .iter()
                    .filter(|n| n.members.iter().any(|m| m.container == c.name))
                    .map(|n| n.name.clone())
                    .chain(
                        st.stopped_networks
                            .iter()
                            .filter(|(of, _)| *of == c.name)
                            .map(|(_, n)| n.clone()),
                    )
                    .map(|name| DetailNetwork {
                        name,
                        ip: String::new(),
                        aliases: vec![],
                        gw_priority: None,
                    })
                    .collect();
                let mounts = st
                    .volumes
                    .iter()
                    .filter(|v| v.users.contains(&c.name))
                    .map(|v| DetailMount {
                        kind: "volume".into(),
                        source: format!("/var/lib/docker/volumes/{}/_data", v.name),
                        destination: "/data".into(),
                        rw: true,
                    })
                    .collect();
                Ok(ContainerDetail {
                    id: format!("{:0>64}", c.name.len()),
                    name: c.name.clone(),
                    image_ref: "img:latest".into(),
                    state: DetailState {
                        status: if c.running { "running" } else { "exited" }.into(),
                        exit_code: 0,
                        restart_count: 0,
                        started_at: String::new(),
                        finished_at: String::new(),
                        oom_killed: false,
                        error: String::new(),
                    },
                    health: None,
                    env: vec![],
                    env_withheld: 0,
                    mounts,
                    networks,
                    labels: c.labels.clone(),
                    restart_policy: String::new(),
                    truncated: false,
                    redactions: 0,
                    scrub_incomplete: false,
                })
            });
        }
        {
            let state = state.clone();
            h.on::<DockerContainerLabels, _>(move |p| {
                if let Some(project) = &p.project
                    && !role_holds(&p.role, project)
                {
                    return Err(tenant_scope(project.as_str()));
                }
                if p.project.is_none() && !matches!(p.role, Role::Admin) {
                    return Err(tenant_scope("docker.container_labels"));
                }
                let st = state.lock().unwrap();
                Ok(ContainerLabelsResult {
                    containers: st
                        .containers
                        .iter()
                        .filter(|c| p.include_stopped || c.running)
                        .filter(|c| p.project.as_ref().is_none_or(|pr| pr.as_str() == c.project))
                        .enumerate()
                        .map(|(i, c)| ContainerLabelsRow {
                            container: c.name.clone(),
                            id: format!("{i:064x}"),
                            values: p
                                .keys
                                .iter()
                                .filter_map(|k| {
                                    let v = match k {
                                        WellKnownLabel::ComposeProject => Some(c.project.clone()),
                                        WellKnownLabel::ComposeService => Some(c.service.clone()),
                                        other => c.labels.get(other.as_str()).cloned(),
                                    };
                                    v.map(|v| (k.as_str().to_string(), v))
                                })
                                .collect(),
                        })
                        .collect(),
                    truncated: false,
                })
            });
        }
        {
            let state = state.clone();
            h.on::<DockerVolumeLs, _>(move |p| {
                if !matches!(p.role, Role::Admin) {
                    return Err(tenant_scope("docker.volume_ls"));
                }
                let st = state.lock().unwrap();
                Ok(VolumeLsResult {
                    volumes: st
                        .volumes
                        .iter()
                        .map(|v| {
                            let containers: Vec<VolumeUser> = v
                                .users
                                .iter()
                                .filter_map(|u| st.containers.iter().find(|c| c.name == *u))
                                .map(|c| VolumeUser {
                                    container: c.name.clone(),
                                    running: c.running,
                                })
                                .collect();
                            VolumeDetail {
                                compose_volume: v
                                    .name
                                    .strip_prefix(&format!("{}_", v.project))
                                    .map(str::to_string),
                                name: v.name.clone(),
                                driver: "local".into(),
                                project: Some(v.project.clone()),
                                orphan: containers.is_empty(),
                                containers,
                                ..VolumeDetail::default()
                            }
                        })
                        .collect(),
                    truncated: false,
                })
            });
        }
        {
            let state = state.clone();
            h.on::<DockerVolumeRemove, _>(move |p| {
                let mut st = state.lock().unwrap();
                let name = p.name.as_str().to_string();
                let i = st
                    .volumes
                    .iter()
                    .position(|v| v.name == name)
                    .ok_or_else(|| not_found(name.clone()))?;
                let v = st.volumes[i].clone();
                if let Some(expect) = &p.expect_project
                    && v.project != expect.as_str()
                {
                    return Err(HelperError::new(ErrorKind::Conflict, "project mismatch")
                        .with("reason", "project_mismatch")
                        .with("target", name));
                }
                if let Ok(pn) = ProjectName::parse(&v.project)
                    && !role_holds(&p.role, &pn)
                {
                    return Err(tenant_scope(&v.project));
                }
                let users: Vec<&str> = v
                    .users
                    .iter()
                    .filter(|u| st.containers.iter().any(|c| c.name == **u))
                    .map(String::as_str)
                    .collect();
                if !users.is_empty() {
                    return Err(HelperError::new(ErrorKind::Conflict, "in use")
                        .with("reason", "in_use")
                        .with("target", name.as_str())
                        .with("containers", users));
                }
                if !st.sticky_volumes {
                    st.volumes.remove(i);
                }
                Ok(VolumeRemoveResult {
                    name: v.name.clone(),
                    project: Some(v.project.clone()),
                })
            });
        }
        h.on::<DockerVolumes, _>(|_| {
            Ok(VolumesResult {
                volumes: vec![],
                truncated: false,
            })
        });
        {
            let (state, root) = (state.clone(), root.clone());
            h.on::<DockerPs, _>(move |p| {
                let st = state.lock().unwrap();
                Ok(st
                    .containers
                    .iter()
                    .filter(|c| p.include_stopped || c.running)
                    .filter(|c| match &p.filter {
                        PsFilter::All => true,
                        PsFilter::Project(pr) => pr.as_str() == c.project,
                        PsFilter::Service(s) => s.as_str() == c.service,
                        PsFilter::Name(n) => n.as_str() == c.name,
                    })
                    .map(|c| ContainerRow {
                        id: format!("{:0>64}", c.name.len()),
                        name: c.name.clone(),
                        state: if c.running { "running" } else { "exited" }.into(),
                        status: "Up".into(),
                        image: "img:latest".into(),
                        project: Some(c.project.clone()),
                        service: Some(c.service.clone()),
                        working_dir: Some(root.join(&c.project).display().to_string()),
                        config_files: Some(vec![
                            root.join(&c.project)
                                .join("compose.yaml")
                                .display()
                                .to_string(),
                        ]),
                        ports: vec![],
                    })
                    .collect())
            });
        }
        {
            // `docker.container_remove`: the same judgement the helper makes.
            // The kind the request named must hold, a running container needs
            // `stop`, and nothing is removed when either fails.
            let (state, root) = (state.clone(), root.clone());
            h.on::<DockerContainerRemove, _>(move |p| {
                let mut st = state.lock().unwrap();
                let name = p.container.as_str().to_string();
                let i = st
                    .containers
                    .iter()
                    .position(|c| c.name == name)
                    .ok_or_else(|| not_found(name.clone()))?;
                let c = st.containers[i].clone();
                let project = ProjectName::parse(&c.project).map_err(|_| not_found(&c.project))?;
                if !role_holds(&p.role, &project) {
                    return Err(tenant_scope(&c.project));
                }
                match p.kind {
                    ContainerRemoveKind::Orphan => {
                        let dir = project_dir(&root, c.project.as_str())
                            .unwrap_or_else(|| root.join(&c.project));
                        let text =
                            std::fs::read_to_string(dir.join("compose.yaml")).unwrap_or_default();
                        if report(&dir, &text).services.contains(&c.service) {
                            return Err(HelperError::new(
                                ErrorKind::Conflict,
                                format!("service {} is still in the project's config", c.service),
                            )
                            .with("reason", "not_orphan")
                            .with("target", c.name));
                        }
                    }
                    ContainerRemoveKind::Job => {
                        let head = format!("{}-{}-job-", c.project, c.service);
                        let hex = c.name.strip_prefix(head.as_str()).unwrap_or_default();
                        let oneoff = c
                            .labels
                            .get("com.docker.compose.oneoff")
                            .map(String::as_str)
                            .unwrap_or_default();
                        let job_hex = hex.len() == 16
                            && hex
                                .bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                        if !job_hex || !oneoff.eq_ignore_ascii_case("true") {
                            return Err(HelperError::new(
                                ErrorKind::Conflict,
                                format!("container {} is not a job container", c.name),
                            )
                            .with("reason", "not_a_job")
                            .with("target", c.name));
                        }
                    }
                }
                if c.running && !p.stop {
                    return Err(HelperError::new(
                        ErrorKind::Conflict,
                        format!("container {} is running; pass stop to remove it", c.name),
                    )
                    .with("reason", "running")
                    .with("target", c.name));
                }
                st.containers.remove(i);
                for n in &mut st.networks {
                    n.members.retain(|m| m.container != c.name);
                }
                Ok(ContainerRemoveResult {
                    container: c.name.clone(),
                    id: format!("{:0>64}", c.name.len()),
                    project: c.project.clone(),
                    service: c.service.clone(),
                    removed: true,
                })
            });
        }

        // Compose.
        {
            let (root, apps_root) = (root.clone(), apps_root.clone());
            h.on::<ComposeLocate, _>(move |p| {
                let own = root.join(p.project.as_str());
                let dir = if own.is_dir() {
                    own
                } else {
                    project_dir(&root, p.project.as_str())
                        .ok_or_else(|| not_found(p.project.as_str()))?
                };
                let rel = dir.file_name().unwrap().to_string_lossy().to_string();
                Ok(LocateResult {
                    dir: PathRef {
                        root: apps_root.clone(),
                        rel: RelPath::parse(&rel).unwrap(),
                    },
                    files: compose_files(&dir),
                    from: ProjectSource::Probe,
                })
            });
        }
        {
            let (root, apps_root) = (root.clone(), apps_root.clone());
            h.on::<ComposeDiscover, _>(move |_| {
                let mut projects = Vec::new();
                let mut names: Vec<String> = std::fs::read_dir(&root)
                    .unwrap()
                    .filter_map(|e| e.ok())
                    .filter(|e| e.path().is_dir())
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .collect();
                names.sort();
                for n in names {
                    let files = compose_files(&root.join(&n));
                    if files.is_empty() {
                        continue;
                    }
                    projects.push(DiscoveredProject {
                        project: ProjectName::parse(&n).unwrap(),
                        root: apps_root.clone(),
                        dir: PathRef {
                            root: apps_root.clone(),
                            rel: RelPath::parse(&n).unwrap(),
                        },
                        files,
                        from: ProjectSource::Probe,
                    });
                }
                Ok(DiscoverResult {
                    projects,
                    skipped: vec![],
                })
            });
        }
        {
            let (state, root) = (state.clone(), root.clone());
            h.on_ctx::<ComposeConfig, _>(move |ctx, p| {
                if p.candidate.is_none()
                    && state
                        .lock()
                        .unwrap()
                        .unrenderable
                        .contains(p.project.as_str())
                {
                    return Ok(ConfigReport {
                        ok: false,
                        error: Some("required variable MEDIA_TAG is missing a value (test)".into()),
                        ..unrendered()
                    });
                }
                let dir = project_dir(&root, p.project.as_str())
                    .unwrap_or_else(|| root.join(p.project.as_str()));
                let text = match &p.candidate {
                    Some(c) => String::from_utf8(ctx.read_input(&c.content)?).unwrap(),
                    None => std::fs::read_to_string(dir.join("compose.yaml"))
                        .map_err(|_| not_found(format!("{}/compose.yaml", dir.display())))?,
                };
                let mut r = report(&dir, &text);
                if p.candidate.is_some() {
                    let st = state.lock().unwrap();
                    r.items = st.candidate_items.clone();
                    if matches!(p.role, Role::Tenant(_)) {
                        r.refusals = st.candidate_refusals.clone();
                    }
                }
                Ok(r)
            });
        }
        {
            let (state, root) = (state.clone(), root.clone());
            h.on::<ComposeRun, _>(move |p| {
                let services: Vec<String> = p
                    .services
                    .iter()
                    .flatten()
                    .map(ToString::to_string)
                    .collect();
                let mut st = state.lock().unwrap();
                st.compose
                    .push((p.project.to_string(), p.verb, services.clone()));
                if st.fail_compose.contains(&p.verb) {
                    return Ok(ExitResult {
                        exit_code: 1,
                        redactions: 0,
                    });
                }
                st.apply(&root, p.project.as_str(), p.verb, &services);
                Ok(ExitResult {
                    exit_code: 0,
                    redactions: 0,
                })
            });
        }
        {
            let state = state.clone();
            h.on::<ComposeDrift, _>(move |p| {
                if !role_holds(&p.role, &p.project) {
                    return Err(tenant_scope(p.project.as_str()));
                }
                let st = state.lock().unwrap();
                Ok(DriftResult {
                    containers: st
                        .containers
                        .iter()
                        .filter(|c| c.project == p.project.as_str())
                        .map(|c| DriftContainer {
                            service: c.service.clone(),
                            container: c.name.clone(),
                            status: if st.stale.contains(&c.name) {
                                DriftStatus::Stale
                            } else {
                                DriftStatus::Current
                            },
                        })
                        .collect(),
                    not_created: vec![],
                })
            });
        }

        {
            let state = state.clone();
            h.on::<ComposeBaselineForget, _>(move |p| match p.role {
                Role::Admin => {
                    let mut st = state.lock().unwrap();
                    if st.fail_baseline_forget {
                        return Err(HelperError::new(
                            ErrorKind::UnsupportedOperation,
                            "compose.baseline_forget is not served by this helper",
                        ));
                    }
                    let first = !st
                        .baseline_forgotten
                        .iter()
                        .any(|(project, _)| project == p.project.as_str());
                    st.baseline_forgotten.push((
                        p.project.to_string(),
                        p.dir.as_ref().map(ToString::to_string),
                    ));
                    Ok(BaselineForgetResult { removed: first })
                }
                Role::Tenant(_) => Err(HelperError::new(
                    ErrorKind::Denied,
                    "compose.baseline_forget is the admin's",
                )
                .with("rule", hlctrl_priv::ops::compose::ADMIN_ONLY)
                .with("target", p.project.as_str())),
            });
        }

        // Host and secrets.
        {
            let state = state.clone();
            h.on::<HostRefScan, _>(move |p| match p.role {
                Role::Admin => {
                    let st = state.lock().unwrap();
                    let needles: Vec<String> = serde_json::to_value(&p.needles)
                        .unwrap()
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|n| n.get("path").and_then(Value::as_str).map(str::to_string))
                        .collect();
                    Ok(RefScanResult {
                        matches: st
                            .ref_matches
                            .iter()
                            .filter(|m| {
                                needles.iter().any(|n| {
                                    m.text.contains(&format!("{n}/")) || m.text.ends_with(n)
                                })
                            })
                            .cloned()
                            .collect(),
                        ..RefScanResult::default()
                    })
                }
                Role::Tenant(_) => Err(HelperError::new(
                    ErrorKind::Denied,
                    "host.ref_scan is the admin's",
                )
                .with("rule", hlctrl_priv::ops::compose::ADMIN_ONLY)),
            });
        }
        {
            let root = root.clone();
            h.on::<SecretDirEnsure, _>(move |p| {
                if !role_holds(&p.role, &p.project) {
                    return Err(tenant_scope(p.project.as_str()));
                }
                let dir = root.join(p.project.as_str()).join("secrets");
                let created = !dir.exists();
                std::fs::create_dir_all(&dir).unwrap();
                Ok(SecretDirEnsureResult {
                    path: dir.display().to_string(),
                    created,
                })
            });
        }
    }
}

/// The directory of compose project `project` under `root`: the one named
/// so, else the one whose compose file sets `name: <project>`.
pub fn project_dir(root: &Path, project: &str) -> Option<PathBuf> {
    let own = root.join(project);
    if own.join("compose.yaml").is_file() {
        return Some(own);
    }
    std::fs::read_dir(root)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|d| {
            std::fs::read_to_string(d.join("compose.yaml"))
                .ok()
                .and_then(|t| hlctrl_priv::yaml::value(&t).ok())
                .and_then(|y| y.get("name").and_then(|n| n.as_str().map(str::to_string)))
                .as_deref()
                == Some(project)
        })
}

/// The docker names of the networks service `service` of `yaml` joins
/// (list or mapping form), through the top-level `name:` of each.
fn service_networks(yaml: &hlctrl_priv::yaml::Value, service: &str) -> Vec<String> {
    let keys: Vec<String> = match yaml
        .get("services")
        .and_then(|s| s.get(service))
        .and_then(|s| s.get("networks"))
    {
        Some(hlctrl_priv::yaml::Value::Sequence(l)) => l
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Some(hlctrl_priv::yaml::Value::Mapping(m)) => m
            .keys()
            .filter_map(|k| k.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    };
    keys.into_iter()
        .map(|k| {
            yaml.get("networks")
                .and_then(|n| n.get(k.as_str()))
                .and_then(|n| n.get("name"))
                .and_then(|n| n.as_str())
                .map_or(k.clone(), str::to_string)
        })
        .collect()
}

/// What the lab's `storage.identify` answers for `abs` (see
/// [`Lab::register`]): `exists: false` when nothing is there, else its kind,
/// its canonical path, the dataset whose mountpoint holds it on ZFS
/// (`is_dataset_root` when the path is that mountpoint) and its subvolume
/// record on btrfs.
pub fn identity_of(
    state: &Mutex<LabState>,
    fs: Filesystem,
    abs: &str,
) -> hlctrl_priv::proto::storage_ops::StorageIdentity {
    use hlctrl_priv::proto::btrfs_ops::BtrfsSubvolumeInfo;
    use hlctrl_priv::proto::storage_ops::{
        BtrfsIdentity, StorageIdentity, StorageKind, ZfsIdentity,
    };
    let Ok(meta) = std::fs::metadata(abs) else {
        return StorageIdentity::default();
    };
    let kind = if meta.is_dir() {
        StorageKind::Dir
    } else if meta.is_file() {
        StorageKind::File
    } else {
        StorageKind::Other
    };
    let st = state.lock().unwrap_or_else(|e| e.into_inner());
    let zfs = (fs == Filesystem::Zfs)
        .then(|| st.owner_of(abs))
        .flatten()
        .map(|(name, ds)| ZfsIdentity {
            dataset: hlctrl_priv::proto::zfs_ops::Dataset::parse(name).unwrap(),
            snapshot: None,
            mountpoint: ds.mountpoint.clone(),
            is_dataset_root: ds.mountpoint.as_deref() == Some(abs),
        });
    let btrfs = (fs == Filesystem::Btrfs).then(|| {
        let sub = (kind == StorageKind::Dir)
            .then(|| st.subvolumes.get(abs))
            .flatten();
        BtrfsIdentity {
            is_subvolume: sub.is_some(),
            subvolume: sub.map(|(id, uuid)| BtrfsSubvolumeInfo {
                uuid: uuid.clone(),
                name: None,
                parent_uuid: None,
                received_uuid: None,
                creation_time: None,
                subvolume_id: Some(*id),
                generation: None,
                parent_id: None,
                top_level_id: None,
                flags: None,
            }),
        }
    });
    StorageIdentity {
        exists: true,
        resolved_path: std::fs::canonicalize(abs)
            .ok()
            .map(|p| p.display().to_string()),
        kind: Some(kind),
        zfs,
        btrfs,
    }
}

/// `<root>/<rel>` of a policy path, absolute.
fn abs_of(root: &Path, p: &PathRef) -> String {
    let rel = p.rel.to_string();
    if rel == "." || rel.is_empty() {
        root.display().to_string()
    } else {
        root.join(rel).display().to_string()
    }
}

fn compose_files(dir: &Path) -> Vec<RelPath> {
    ["compose.yaml", "docker-compose.yml"]
        .iter()
        .filter(|f| dir.join(f).is_file())
        .map(|f| RelPath::parse(f).unwrap())
        .collect()
}

/// A report of a render that failed, before its error is set.
fn unrendered() -> ConfigReport {
    ConfigReport {
        ok: false,
        error: None,
        services: vec![],
        host_paths: vec![],
        items: vec![],
        refusals: vec![],
        baseline: Default::default(),
        depends_on: Default::default(),
        redactions: 0,
        standards: None,
    }
}

/// `include:` (plain paths, or `path:`), merged one level deep as compose
/// merges them: each included file's top-level mappings join the main file's.
/// `yaml` is the main file's parse; its `include` key is taken out. The
/// included files, by absolute path and text, in include order.
///
/// # Errors
///
/// The first include that names no file, as the helper's render puts it.
fn merge_includes(
    dir: &Path,
    yaml: &mut hlctrl_priv::yaml::Value,
) -> std::result::Result<Vec<(String, String)>, String> {
    let mut included = Vec::new();
    let items = yaml
        .as_mapping_mut()
        .and_then(|m| m.remove("include"))
        .and_then(|v| v.as_sequence().cloned());
    for item in items.iter().flatten() {
        let rel = match item {
            hlctrl_priv::yaml::Value::String(s) => s.clone(),
            other => other
                .get("path")
                .and_then(|p| p.as_str())
                .unwrap_or_default()
                .to_string(),
        };
        let path = dir.join(rel.trim_start_matches("./"));
        let Ok(ftext) = std::fs::read_to_string(&path) else {
            return Err(format!("include {}: no such file (test)", path.display()));
        };
        let fy: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(&ftext).unwrap_or_default();
        for (k, v) in fy.as_mapping().into_iter().flatten() {
            let (Some(m), Some(add)) = (yaml.as_mapping_mut(), v.as_mapping()) else {
                continue;
            };
            let slot = m
                .entry(k.clone())
                .or_insert_with(|| hlctrl_priv::yaml::Value::Mapping(Default::default()));
            if slot.is_null() {
                *slot = hlctrl_priv::yaml::Value::Mapping(Default::default());
            }
            if let Some(sm) = slot.as_mapping_mut() {
                for (ak, av) in add {
                    sm.insert(ak.clone(), av.clone());
                }
            }
        }
        // The helper's sources hold only what lies in the project directory.
        if !rel.starts_with("../") {
            included.push((path.display().to_string(), ftext));
        }
    }
    Ok(included)
}

/// The dry run of `text` in `dir`, as the helper reports it for an admin.
fn report(dir: &Path, text: &str) -> ConfigReport {
    let mut yaml: hlctrl_priv::yaml::Value = hlctrl_priv::yaml::value(text).unwrap_or_default();
    let included = match merge_includes(dir, &mut yaml) {
        Ok(files) => files,
        Err(error) => {
            return ConfigReport {
                ok: false,
                error: Some(error),
                ..unrendered()
            };
        }
    };
    let services = yaml
        .get("services")
        .and_then(|s| s.as_mapping())
        .map(|m| {
            m.keys()
                .filter_map(|k| k.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let base_path = std::fs::read_to_string(dir.join(".env"))
        .ok()
        .and_then(|e| {
            e.lines()
                .find_map(|l| l.strip_prefix("PROJECT_BASE_PATH=").map(str::to_string))
        });
    ConfigReport {
        ok: true,
        error: None,
        services,
        host_paths: vec![],
        items: vec![],
        refusals: vec![],
        baseline: Default::default(),
        depends_on: Default::default(),
        redactions: 0,
        standards: Some(StandardsSources {
            project_dir: dir.display().to_string(),
            files: std::iter::once(StandardsFile {
                path: dir.join("compose.yaml").display().to_string(),
                text: text.to_string(),
                base_path: base_path.clone(),
                ..StandardsFile::default()
            })
            .chain(included.into_iter().map(|(path, text)| StandardsFile {
                path,
                text,
                included: true,
                base_path: base_path.clone(),
                ..StandardsFile::default()
            }))
            .collect(),
            // `${PROJECT_BASE_PATH}` resolved, as compose's render has it.
            render: {
                let mut v = serde_json::to_value(yaml).unwrap_or_default();
                if let Some(b) = &base_path {
                    interpolate_base(&mut v, b);
                }
                v
            },
            omitted: vec![],
            networks: vec![],
            image_healthchecks: Default::default(),
            image_tools: Default::default(),
        }),
    }
}

/// Every `${PROJECT_BASE_PATH}` in the strings of `v` replaced by `base`.
fn interpolate_base(v: &mut Value, base: &str) {
    match v {
        Value::String(s) => *s = s.replace("${PROJECT_BASE_PATH}", base),
        Value::Array(a) => a.iter_mut().for_each(|x| interpolate_base(x, base)),
        Value::Object(m) => m.values_mut().for_each(|x| interpolate_base(x, base)),
        _ => {}
    }
}

fn change(before: Sha256Hex, before_text: String, st: &LabState) -> SanoidChangeResult {
    SanoidChangeResult {
        changed: true,
        sha256_before: before,
        sha256_after: st.sanoid_sha(),
        before: before_text,
        after: st.sanoid_text(),
        kept_keys: vec![],
        warnings: vec![],
    }
}

/// `zfs destroy -r` of `name` (or its dry run).
fn destroy(
    state: &Mutex<LabState>,
    _root: &Path,
    name: &str,
    dry_run: bool,
) -> std::result::Result<ZfsDestroyResult, HelperError> {
    let mut st = state.lock().unwrap();
    let gone: Vec<String> = st.within(name).map(|(n, _)| n.clone()).collect();
    if gone.is_empty() {
        return Err(not_found(name));
    }
    if dry_run {
        return Ok(ZfsDestroyResult {
            would_destroy: Some(gone),
            reclaim: Some("4M".into()),
            hidden: Some(0),
        });
    }
    if let Some(m) = st.datasets[name].mountpoint.clone() {
        let _ = std::fs::remove_dir_all(m);
    }
    for n in gone {
        st.datasets.remove(&n);
    }
    Ok(ZfsDestroyResult::default())
}

/// [`ComposeStep`] over a [`Lab`]'s state: what `compose.run` does there.
pub struct LabCompose {
    state: Arc<Mutex<LabState>>,
    root: PathBuf,
}

#[async_trait]
impl ComposeStep for LabCompose {
    async fn run(
        &self,
        _node: &str,
        project: &ProjectName,
        verb: ComposeVerb,
        services: &[ServiceName],
    ) -> Result<Value> {
        let services: Vec<String> = services.iter().map(ToString::to_string).collect();
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.compose
            .push((project.to_string(), verb, services.clone()));
        for (abs, b) in std::mem::take(&mut st.late_holders) {
            st.btrfs_holders.entry(abs).or_default().push(b);
        }
        for snap in std::mem::take(&mut st.late_snapshots) {
            std::fs::create_dir(&snap).unwrap();
            st.btrfs_snapshots.insert(snap);
        }
        if st.fail_compose.contains(&verb) {
            return Err(HlError::Compose(format!("{verb:?} failed (test)")));
        }
        st.apply(&self.root, project.as_str(), verb, &services);
        Ok(Value::Null)
    }
}

/// A [`super::judge::LifecycleJudge`] that records every approval asked and
/// answers it as told.
#[derive(Default)]
pub struct AskingJudge {
    pub decline: bool,
    pub asked: Mutex<Vec<super::judge::ApprovalAsk>>,
}

impl AskingJudge {
    pub fn declining() -> Self {
        Self {
            decline: true,
            ..Self::default()
        }
    }

    pub fn asked(&self) -> Vec<super::judge::ApprovalAsk> {
        self.asked.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[async_trait]
impl super::judge::LifecycleJudge for AskingJudge {
    async fn approve(&self, ask: &super::judge::ApprovalAsk) -> Result<()> {
        self.asked
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(ask.clone());
        if self.decline {
            return Err(HlError::ApprovalDeclined {
                gate: "test",
                answer: "declined",
            });
        }
        Ok(())
    }

    fn write_gate(&self) -> crate::approval_gate::WriteGate<'_> {
        crate::approval_gate::ADMIN
    }
}

impl Lab {
    /// A state clone under `tmp` that a changelog entry can land in (a
    /// working clone of a bare remote, on `master`), with this node's
    /// inventory written where [`crate::config::Config::with_state_root`]
    /// reads it. The clone's path.
    pub fn state_repo(&self, tmp: &Path) -> PathBuf {
        let git = |dir: &Path, args: &[&str]| {
            let ok = std::process::Command::new("git")
                .args(args)
                .current_dir(dir)
                .output()
                .expect("git runs")
                .status
                .success();
            assert!(ok, "git {args:?} in {}", dir.display());
        };
        let bare = tmp.join("state.git");
        let work = tmp.join("state");
        std::fs::create_dir_all(&bare).unwrap();
        git(&bare, &["init", "-q", "--bare", "-b", "master"]);
        git(tmp, &["clone", "-q", bare.to_str().unwrap(), "state"]);
        git(&work, &["config", "user.email", "test@example.com"]);
        git(&work, &["config", "user.name", "Test"]);
        git(&work, &["checkout", "-q", "-b", "master"]);
        std::fs::create_dir_all(work.join("changes")).unwrap();
        std::fs::write(work.join("README.md"), "state\n").unwrap();
        git(&work, &["add", "README.md"]);
        git(&work, &["commit", "-q", "-m", "init"]);
        git(&work, &["push", "-q", "-u", "origin", "master"]);
        std::fs::create_dir_all(work.join("inventory")).unwrap();
        std::fs::write(work.join("inventory/nodes.yaml"), self.inventory_yaml()).unwrap();
        work
    }

    /// The changelog entries landed in [`Lab::state_repo`]'s remote.
    pub fn landed(tmp: &Path) -> Vec<String> {
        let out = std::process::Command::new("git")
            .args(["ls-tree", "-r", "--name-only", "master", "changes"])
            .current_dir(tmp.join("state.git"))
            .output()
            .expect("git runs");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_string)
            .collect()
    }
}

/// The `.snapshots` names and the blockers of deleting the subvolume at
/// `abs`, as `btrfs.destroy_preflight` reports them.
fn btrfs_check(
    st: &LabState,
    abs: &str,
) -> (
    Vec<String>,
    Vec<hlctrl_priv::proto::btrfs_ops::BtrfsBlocker>,
) {
    use hlctrl_priv::proto::btrfs_ops::BtrfsBlocker;
    let dir = Path::new(abs);
    let mut blockers = Vec::new();
    if hlctrl_priv::ops::project::COMPOSE_FILENAMES
        .iter()
        .any(|f| dir.join(f).is_file())
    {
        blockers.push(BtrfsBlocker::ProjectDirectory {
            project: dir.file_name().unwrap().to_string_lossy().to_string(),
        });
    }
    let prefix = format!("{abs}/.snapshots/");
    let snaps: Vec<String> = st
        .btrfs_snapshots
        .iter()
        .filter_map(|s| s.strip_prefix(&prefix).map(str::to_string))
        .collect();
    for (i, s) in snaps.iter().enumerate() {
        blockers.push(BtrfsBlocker::NestedSubvolume {
            path: format!(".snapshots/{s}"),
            subvolume_id: 900 + i as u64,
        });
    }
    blockers.extend(st.btrfs_holders.get(abs).cloned().unwrap_or_default());
    (snaps, blockers)
}

impl Lab {
    /// A process no scan of the lab's nodes can inspect from now on.
    pub fn uninspected(&self, pid: u32, comm: &str) {
        self.st()
            .uninspected
            .push(hlctrl_priv::proto::zfs_ops::UninspectedProcess {
                pid,
                comm: Some(comm.to_string()),
                what: vec!["cwd".to_string()],
                errno: 13,
            });
    }

    /// A container of `project` that is not running and needs `network`. A
    /// `name` docker would not give one cannot be inspected.
    pub fn stopped_user(&self, name: &str, project: &str, network: &str) {
        let mut st = self.st();
        st.containers.push(Ctr {
            name: name.into(),
            project: project.into(),
            service: "idle".into(),
            running: false,
            labels: BTreeMap::new(),
        });
        st.stopped_networks.push((name.into(), network.into()));
    }

    /// A blocker a btrfs delete preflight of project `project` reports
    /// beyond its own snapshots and compose files.
    pub fn btrfs_holder(&self, project: &str, b: hlctrl_priv::proto::btrfs_ops::BtrfsBlocker) {
        let abs = self.apps().join(project).display().to_string();
        self.st().btrfs_holders.entry(abs).or_default().push(b);
    }

    /// A blocker that appears on project `project`'s subvolume once the
    /// lifecycle's compose runs start: after the plan's preflight passed.
    pub fn btrfs_late_holder(&self, project: &str, b: hlctrl_priv::proto::btrfs_ops::BtrfsBlocker) {
        let abs = self.apps().join(project).display().to_string();
        self.st().late_holders.push((abs, b));
    }

    /// Make `btrfs.subvolume_delete` fail from now on.
    pub fn fail_subvolume_delete(&self) {
        self.st().fail_subvolume_delete = true;
    }

    /// A snapshot named `name` that appears under project `project`'s
    /// `.snapshots` once the lifecycle's compose runs start.
    pub fn btrfs_late_snapshot(&self, project: &str, name: &str) {
        let abs = self
            .apps()
            .join(project)
            .join(".snapshots")
            .join(name)
            .display()
            .to_string();
        self.st().late_snapshots.push(abs);
    }

    /// The `btrfs.*` ops over [`LabState::subvolumes`], and a `dir.rename`
    /// that moves a subvolume's record with its directory.
    fn register_btrfs(&self) {
        use hlctrl_priv::proto::btrfs_ops::{
            BtrfsDeleteResult, BtrfsDestroyCheck, BtrfsDestroyPreflight, BtrfsSnapshot,
            BtrfsSnapshotDelete, BtrfsSnapshotResult, BtrfsSnapshotRow, BtrfsSnapshots,
            BtrfsSnapshotsResult, BtrfsSubvolumeCreate, BtrfsSubvolumeCreateResult,
            BtrfsSubvolumeDelete, BtrfsSubvolumeInfo, BtrfsSubvolumeShow,
        };
        use hlctrl_priv::proto::fs_ops::DirRename;
        let h = &self.h;
        let root = self.apps();
        let state = self.state.clone();
        let info = |id: u64, uuid: &str| BtrfsSubvolumeInfo {
            uuid: uuid.to_string(),
            name: None,
            parent_uuid: None,
            received_uuid: None,
            creation_time: None,
            subvolume_id: Some(id),
            generation: None,
            parent_id: None,
            top_level_id: None,
            flags: None,
        };
        {
            let (state, root) = (state.clone(), root.clone());
            h.on::<BtrfsSubvolumeShow, _>(move |p| {
                let abs = abs_of(&root, &p.path);
                Ok(state
                    .lock()
                    .unwrap()
                    .subvolumes
                    .get(&abs)
                    .map(|(id, u)| info(*id, u)))
            });
        }
        {
            let (state, root) = (state.clone(), root.clone());
            h.on::<BtrfsSubvolumeCreate, _>(move |p| {
                let abs = abs_of(&root, &p.subvolume);
                if Path::new(&abs).exists() {
                    return Err(
                        HelperError::new(ErrorKind::Conflict, "exists").with("reason", "exists")
                    );
                }
                std::fs::create_dir(&abs).map_err(|_| not_found(abs.clone()))?;
                std::fs::create_dir(format!("{abs}/.snapshots")).unwrap();
                let mut st = state.lock().unwrap();
                let id = 300 + st.subvolumes.len() as u64;
                let uuid = format!("uuid-new-{id}");
                st.subvolumes.insert(abs, (id, uuid.clone()));
                Ok(BtrfsSubvolumeCreateResult {
                    subvolume: p.subvolume.clone(),
                    subvolume_id: Some(id),
                    uuid: Some(uuid),
                    snapshot_dir: PathRef {
                        root: p.subvolume.root.clone(),
                        rel: p.subvolume.rel.join(".snapshots").unwrap(),
                    },
                    after: None,
                })
            });
        }
        {
            let (state, root) = (state.clone(), root.clone());
            h.on::<BtrfsSnapshot, _>(move |p| {
                let abs = abs_of(&root, &p.subvolume);
                let mut st = state.lock().unwrap();
                if !st.subvolumes.contains_key(&abs) {
                    return Err(not_found(abs));
                }
                let slug = serde_json::to_value(&p.slug).unwrap();
                let name = format!(
                    "pre-{}-{}",
                    slug.as_str().unwrap_or("x"),
                    st.btrfs_snapshots.len()
                );
                std::fs::create_dir(format!("{abs}/.snapshots/{name}")).unwrap();
                st.btrfs_snapshots
                    .insert(format!("{abs}/.snapshots/{name}"));
                Ok(BtrfsSnapshotResult {
                    snapshot: PathRef {
                        root: p.subvolume.root.clone(),
                        rel: p
                            .subvolume
                            .rel
                            .join(".snapshots")
                            .unwrap()
                            .join(&name)
                            .unwrap(),
                    },
                    before: None,
                    after: None,
                })
            });
        }
        {
            let (state, root) = (state.clone(), root.clone());
            h.on::<BtrfsSnapshots, _>(move |p| {
                let abs = abs_of(&root, &p.subvolume);
                let st = state.lock().unwrap();
                let (snaps, _) = btrfs_check(&st, &abs);
                Ok(BtrfsSnapshotsResult {
                    snapshot_dir: true,
                    snapshots: snaps
                        .into_iter()
                        .enumerate()
                        .map(|(i, name)| BtrfsSnapshotRow {
                            name,
                            subvolume_id: 900 + i as u64,
                            uuid: format!("snap-{i}"),
                            creation_time: None,
                        })
                        .collect(),
                    ..BtrfsSnapshotsResult::default()
                })
            });
        }
        {
            let (state, root) = (state.clone(), root.clone());
            h.on::<BtrfsSnapshotDelete, _>(move |p| {
                let abs = abs_of(&root, &p.snapshot);
                let mut st = state.lock().unwrap();
                if !st.btrfs_snapshots.remove(&abs) {
                    return Err(not_found(abs));
                }
                std::fs::remove_dir_all(&abs).unwrap();
                Ok(BtrfsDeleteResult {
                    deleted: p.snapshot.clone(),
                    subvolume_id: 900,
                    before: None,
                })
            });
        }
        {
            let (state, root) = (state.clone(), root.clone());
            h.on::<BtrfsDestroyPreflight, _>(move |p| {
                let abs = abs_of(&root, &p.subvolume);
                let st = state.lock().unwrap();
                let (id, uuid) = st
                    .subvolumes
                    .get(&abs)
                    .cloned()
                    .ok_or_else(|| not_found(abs.clone()))?;
                let (snaps, blockers) = btrfs_check(&st, &abs);
                Ok(BtrfsDestroyCheck {
                    subvolume_id: id,
                    uuid,
                    fs_path: abs.trim_start_matches('/').to_string(),
                    snapshots: snaps,
                    containers_known: true,
                    blockers,
                    uninspected: st.uninspected.clone(),
                })
            });
        }
        {
            let (state, root) = (state.clone(), root.clone());
            h.on::<BtrfsSubvolumeDelete, _>(move |p| {
                let abs = abs_of(&root, &p.subvolume);
                let mut st = state.lock().unwrap();
                let (id, _) = st
                    .subvolumes
                    .get(&abs)
                    .cloned()
                    .ok_or_else(|| not_found(abs.clone()))?;
                if st.fail_subvolume_delete {
                    return Err(HelperError::new(ErrorKind::Internal, "btrfs failed (test)"));
                }
                let (_, blockers) = btrfs_check(&st, &abs);
                if !blockers.is_empty() {
                    return Err(HelperError::new(ErrorKind::Conflict, "blocked")
                        .with("reason", "blocked")
                        .with("blockers", serde_json::to_value(&blockers).unwrap()));
                }
                std::fs::remove_dir_all(&abs).unwrap();
                st.subvolumes.remove(&abs);
                Ok(BtrfsDeleteResult {
                    deleted: p.subvolume.clone(),
                    subvolume_id: id,
                    before: None,
                })
            });
        }
        {
            let (state, root) = (state.clone(), root.clone());
            h.on::<DirRename, _>(move |p| {
                let (from, to) = (abs_of(&root, &p.from), abs_of(&root, &p.to));
                if Path::new(&to).exists() {
                    return Err(
                        HelperError::new(ErrorKind::Conflict, "exists").with("reason", "exists")
                    );
                }
                std::fs::rename(&from, &to).map_err(|_| not_found(from.clone()))?;
                let mut st = state.lock().unwrap();
                if let Some(v) = st.subvolumes.remove(&from) {
                    st.subvolumes.insert(to.clone(), v);
                }
                let moved: Vec<String> = st
                    .btrfs_snapshots
                    .iter()
                    .filter(|s| s.starts_with(&format!("{from}/")))
                    .cloned()
                    .collect();
                for s in moved {
                    st.btrfs_snapshots.remove(&s);
                    st.btrfs_snapshots
                        .insert(format!("{to}{}", &s[from.len()..]));
                }
                Ok(hlctrl_priv::proto::types::Mutated {
                    before: None,
                    after: None,
                })
            });
        }
    }
}
