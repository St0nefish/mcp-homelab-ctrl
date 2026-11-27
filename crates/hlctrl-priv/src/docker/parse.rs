//! Parsers for docker's output. Pure functions over bytes.
//!
//! Every listing is requested through a fixed Go template that renders one
//! JSON object per line (`{{json …}}` escapes every value), so no field
//! separator can be forged by a container name or a label value. Rows are
//! split with `str::lines()` only (the `line` rule) and never trimmed; an
//! unparsable row is an error, never skipped.

use std::collections::BTreeMap;

use serde::Deserialize;

use super::args::{ContainerId, NetworkName, VolumeName};
use crate::proto::docker_ops::{
    ComposePsRow, ContainerDetail, ContainerInspect, ContainerRow, DETAIL_HEALTH_LOG_MAX,
    DETAIL_LIST_MAX, DETAIL_VALUE_MAX, DetailHealth, DetailMount, DetailNetwork, DetailState,
    DfResult, DfRow, EnvVar, HealthProbe, ImageInspect, ImagePruneResult, ImageRow, NetworkMember,
    NetworkRow, WellKnownLabel,
};

/// `docker ps --format`: one JSON object per container. `.Labels` is a
/// comma-joined string in `docker ps`, and `config_files` itself holds
/// commas, so each label is fetched on its own with `.Label`.
pub const PS_FORMAT: &str = concat!(
    r#"{"id":{{json .ID}},"names":{{json .Names}},"state":{{json .State}},"#,
    r#""status":{{json .Status}},"image":{{json .Image}},"ports":{{json .Ports}},"#,
    r#""project":{{json (.Label "com.docker.compose.project")}},"#,
    r#""service":{{json (.Label "com.docker.compose.service")}},"#,
    r#""working_dir":{{json (.Label "com.docker.compose.project.working_dir")}},"#,
    r#""config_files":{{json (.Label "com.docker.compose.project.config_files")}},"#,
    r#""created":{{json .CreatedAt}}}"#
);

/// `docker ps --format` for the config-hash comparison of `start` and
/// `restart` (and `compose.drift`): each container's names, the image
/// reference it was created from, and its compose service, one-off and
/// config-hash labels.
pub const CONFIG_HASH_FORMAT: &str = concat!(
    r#"{"names":{{json .Names}},"image":{{json .Image}},"#,
    r#""service":{{json (.Label "com.docker.compose.service")}},"#,
    r#""oneoff":{{json (.Label "com.docker.compose.oneoff")}},"#,
    r#""config_hash":{{json (.Label "com.docker.compose.config-hash")}}}"#
);

/// `docker inspect --type container --format`: the fixed subset
/// `docker.container_inspect` needs. Env and the rest of the config never
/// leave dockerd.
pub const INSPECT_FORMAT: &str = concat!(
    r#"{"id":{{json .Id}},"name":{{json .Name}},"image":{{json .Image}},"#,
    r#""config_image":{{json .Config.Image}},"state":{{json .State.Status}},"#,
    r#""pid":{{json .State.Pid}},"privileged":{{json .HostConfig.Privileged}},"#,
    r#""pid_mode":{{json .HostConfig.PidMode}},"#,
    r#""network_mode":{{json .HostConfig.NetworkMode}},"#,
    r#""cap_add":{{json .HostConfig.CapAdd}},"devices":{{json .HostConfig.Devices}},"#,
    r#""mounts":{{json .Mounts}},"labels":{{json .Config.Labels}}}"#
);

/// `docker inspect --type container --format`: what seeding a project's
/// baseline reads of each of its containers (`baseline::seed`): whether it
/// runs, the mounts, the networks attached, the compose labels, and the
/// `HostConfig` fields
/// that hold out-of-scope items. Env and the rest of the config never leave
/// dockerd. Each field is one docker always renders.
pub const BASELINE_FORMAT: &str = concat!(
    r#"{"id":{{json .Id}},"name":{{json .Name}},"running":{{json .State.Running}},"#,
    r#""privileged":{{json .HostConfig.Privileged}},"cap_add":{{json .HostConfig.CapAdd}},"#,
    r#""network_mode":{{json .HostConfig.NetworkMode}},"pid_mode":{{json .HostConfig.PidMode}},"#,
    r#""ipc_mode":{{json .HostConfig.IpcMode}},"uts_mode":{{json .HostConfig.UTSMode}},"#,
    r#""cgroupns_mode":{{json .HostConfig.CgroupnsMode}},"#,
    r#""userns_mode":{{json .HostConfig.UsernsMode}},"#,
    r#""security_opt":{{json .HostConfig.SecurityOpt}},"devices":{{json .HostConfig.Devices}},"#,
    r#""device_cgroup_rules":{{json .HostConfig.DeviceCgroupRules}},"#,
    r#""log_config":{{json .HostConfig.LogConfig}},"group_add":{{json .HostConfig.GroupAdd}},"#,
    r#""mounts":{{json .Mounts}},"networks":{{json .NetworkSettings.Networks}},"#,
    r#""labels":{{json .Config.Labels}}}"#
);

/// `docker inspect --type container --format`: what `docker.container_detail`
/// needs, env included. Each field is a whole object docker always renders
/// (`.State`, `.Mounts`, ...), never a path into one that may be absent:
/// `.State.Health` is missing without a healthcheck, and a template naming
/// it falls back to the raw JSON with `missingkey=error` (see
/// [`IMAGE_FORMAT`]). The parser keeps the subset [`container_detail`]
/// documents.
pub const DETAIL_FORMAT: &str = concat!(
    r#"{"id":{{json .Id}},"name":{{json .Name}},"config_image":{{json .Config.Image}},"#,
    r#""restart_count":{{json .RestartCount}},"state":{{json .State}},"#,
    r#""env":{{json .Config.Env}},"mounts":{{json .Mounts}},"#,
    r#""networks":{{json .NetworkSettings.Networks}},"labels":{{json .Config.Labels}},"#,
    r#""restart_policy":{{json .HostConfig.RestartPolicy}}}"#
);

/// `docker inspect --type container --format`: pid, id and name, one line
/// per container, for the pid map (`proc.mount_holders`).
pub const PID_FORMAT: &str =
    r#"{"pid":{{json .State.Pid}},"id":{{json .Id}},"name":{{json .Name}}}"#;

/// `docker image inspect --format`.
///
/// docker executes an image template against the raw inspect JSON with
/// `missingkey=error`, and the engine omits `Variant` when it is empty (every
/// amd64 image), so `.Variant` fails the whole command. `index` on a map
/// returns the zero value for a missing key, which `json` renders as `null`;
/// the engine omits `Config.Healthcheck` the same way, for an image without
/// one. `Id`, `RepoDigests`, `Os`, `Architecture` and `Config` are always
/// present; every other key is read with `index`.
pub const IMAGE_FORMAT: &str = concat!(
    r#"{"id":{{json .Id}},"repo_digests":{{json .RepoDigests}},"os":{{json .Os}},"#,
    r#""arch":{{json .Architecture}},"variant":{{json (index . "Variant")}},"#,
    r#""healthcheck":{{json (index .Config "Healthcheck")}}}"#
);

/// `docker image inspect --format`: the graph driver and its data (layer
/// directories), for [`crate::fsops::layers`]. The whole `GraphDriver`
/// object through `index`: the engine may omit it (the containerd image
/// store), and `.GraphDriver.Name` would then fail the command (see
/// [`IMAGE_FORMAT`]).
pub const IMAGE_LAYERS_FORMAT: &str = r#"{"graph_driver":{{json (index . "GraphDriver")}}}"#;

#[derive(Deserialize)]
struct LayersLine {
    #[serde(default)]
    graph_driver: Option<GraphDriver>,
}

#[derive(Deserialize)]
struct GraphDriver {
    #[serde(rename = "Name", default)]
    name: Option<String>,
    #[serde(rename = "Data", default)]
    data: Option<std::collections::BTreeMap<String, String>>,
}

/// The layer directories of an overlay2 image, top-most first
/// (`UpperDir`, then `LowerDir`'s list), from
/// `docker image inspect --format IMAGE_LAYERS_FORMAT`. `None` for any
/// other driver (the containerd image store reports none), and for a
/// directory that is not an absolute `.../overlay2/<id>/diff` path.
pub fn image_layers(bytes: &[u8]) -> Option<Vec<String>> {
    let mut lines: Vec<LayersLine> = json_lines("docker image inspect", bytes).ok()?;
    if lines.len() != 1 {
        return None;
    }
    let g = lines.remove(0).graph_driver?;
    if g.name.as_deref() != Some("overlay2") {
        return None;
    }
    let data = g.data?;
    let mut dirs = vec![data.get("UpperDir")?.clone()];
    if let Some(lower) = data.get("LowerDir").filter(|s| !s.is_empty()) {
        dirs.extend(lower.split(':').map(str::to_string));
    }
    let ok = dirs.iter().all(|d| {
        d.starts_with('/')
            && d.ends_with("/diff")
            && d.contains("/overlay2/")
            && !d.split('/').any(|c| c == "." || c == "..")
    });
    ok.then_some(dirs)
}

/// `docker volume ls --format`: each name as a JSON string.
pub const VOLUME_LS_FORMAT: &str = "{{json .Name}}";

/// `docker network ls --format`: each name as a JSON string.
pub const NETWORK_LS_FORMAT: &str = "{{json .Name}}";

/// `docker network inspect --format`.
pub const NETWORK_INSPECT_FORMAT: &str = r#"{"name":{{json .Name}},"driver":{{json .Driver}},"options":{{json .Options}},"labels":{{json .Labels}}}"#;

/// `docker volume inspect --format`.
pub const VOLUME_INSPECT_FORMAT: &str = r#"{"name":{{json .Name}},"driver":{{json .Driver}},"options":{{json .Options}},"labels":{{json .Labels}}}"#;

/// `--format '{{json .}}'` for `image ls` and `system df`.
pub const JSON_ROW: &str = "{{json .}}";

/// Why docker's output did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unparsable {what} output at line {line}: {detail}")]
pub struct ParseError {
    pub what: &'static str,
    pub line: usize,
    pub detail: String,
}

fn utf8<'a>(what: &'static str, bytes: &'a [u8]) -> Result<&'a str, ParseError> {
    std::str::from_utf8(bytes).map_err(|e| ParseError {
        what,
        line: 0,
        detail: e.to_string(),
    })
}

/// Decode one JSON object per line.
fn json_lines<T: for<'de> Deserialize<'de>>(
    what: &'static str,
    bytes: &[u8],
) -> Result<Vec<T>, ParseError> {
    utf8(what, bytes)?
        .lines()
        .enumerate()
        .map(|(i, l)| {
            serde_json::from_str(l).map_err(|e| ParseError {
                what,
                line: i + 1,
                detail: e.to_string(),
            })
        })
        .collect()
}

fn non_empty(s: String) -> Option<String> {
    (!s.is_empty()).then_some(s)
}

#[derive(Deserialize)]
struct PsLine {
    id: String,
    names: String,
    state: String,
    status: String,
    image: String,
    ports: String,
    project: String,
    service: String,
    working_dir: String,
    config_files: String,
    #[serde(default)]
    created: String,
}

/// A parsed `docker ps` row: the wire row, its typed id, and every name
/// docker listed for it (`.Names` is comma-joined when a container has
/// legacy links).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsEntry {
    pub id: ContainerId,
    pub names: Vec<String>,
    pub row: ContainerRow,
    /// `.CreatedAt` as seconds since the epoch; 0 when docker's text did not
    /// parse (oldest).
    pub created: i64,
}

/// Parse docker's `.CreatedAt` (`2024-05-01 10:20:30 +0200 CEST`) to
/// seconds since the epoch, UTC.
pub fn created_at(s: &str) -> Option<i64> {
    let mut parts = s.split(' ');
    let date = parts.next()?;
    let time = parts.next()?;
    let offset = parts.next()?;
    let num = |t: &str| t.parse::<i64>().ok();
    let d: Vec<i64> = date.split('-').map(num).collect::<Option<_>>()?;
    let t: Vec<i64> = time
        .split('.')
        .next()?
        .split(':')
        .map(num)
        .collect::<Option<_>>()?;
    let ([y, m, day], [hh, mm, ss]) = (d.as_slice(), t.as_slice()) else {
        return None;
    };
    let (sign, off) = match offset.as_bytes().first()? {
        b'+' => (1, &offset[1..]),
        b'-' => (-1, &offset[1..]),
        _ => return None,
    };
    if off.len() != 4 {
        return None;
    }
    let off_s = sign * (num(&off[..2])? * 3600 + num(&off[2..])? * 60);
    // Days from the civil date (Howard Hinnant's algorithm).
    let (y, m) = if *m <= 2 { (y - 1, m + 9) } else { (*y, m - 3) };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss - off_s)
}

/// Parse `docker ps --format PS_FORMAT` output.
///
/// # Errors
///
/// [`ParseError`] for a row that is not the template's JSON, or an id that is
/// not 64 hex characters.
pub fn ps(bytes: &[u8]) -> Result<Vec<PsEntry>, ParseError> {
    let lines: Vec<PsLine> = json_lines("docker ps", bytes)?;
    lines
        .into_iter()
        .enumerate()
        .map(|(i, l)| {
            let id = ContainerId::parse(&l.id).ok_or_else(|| ParseError {
                what: "docker ps",
                line: i + 1,
                detail: "id is not 64 lowercase hex characters".into(),
            })?;
            let names: Vec<String> = l.names.split(',').map(str::to_string).collect();
            let row = ContainerRow {
                id: l.id,
                name: names.first().cloned().unwrap_or_default(),
                state: l.state,
                status: l.status,
                image: l.image,
                project: non_empty(l.project),
                service: non_empty(l.service),
                working_dir: non_empty(l.working_dir),
                config_files: non_empty(l.config_files)
                    .map(|c| c.split(',').map(str::to_string).collect()),
                ports: l
                    .ports
                    .split(", ")
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect(),
            };
            Ok(PsEntry {
                id,
                names,
                row,
                created: created_at(&l.created).unwrap_or(0),
            })
        })
        .collect()
}

#[derive(Debug, Clone, Deserialize)]
struct MountLine {
    #[serde(rename = "Source", default)]
    source: String,
    /// A mount whose `RW` docker does not report counts as writable.
    #[serde(rename = "RW", default = "crate::policy::schema::default_true")]
    rw: bool,
    /// docker's mount type (`bind`, `volume`, `tmpfs`, ...). `None` when
    /// docker does not report it.
    #[serde(rename = "Type", default)]
    kind: Option<String>,
}

impl MountLine {
    /// Whether the host-directory rule judges this mount's source: every
    /// mount except a docker `volume`, whose `Source` is the volume's data
    /// directory under `/var/lib/docker/volumes`, not a path the container's
    /// creator chose. A mount whose type docker does not report, or reports
    /// as anything else, is judged as a bind.
    fn judged_as_bind(&self) -> bool {
        self.kind.as_deref() != Some("volume")
    }
}

#[derive(Debug, Clone, Deserialize)]
struct InspectLine {
    id: String,
    name: String,
    image: String,
    config_image: String,
    state: String,
    pid: i64,
    privileged: bool,
    pid_mode: String,
    network_mode: String,
    /// `null` when the container adds no capability.
    #[serde(default)]
    cap_add: Option<Vec<String>>,
    /// `null` when the container maps no device; only the count matters.
    #[serde(default)]
    devices: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    mounts: Option<Vec<MountLine>>,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
}

/// The privileged judgement (§10.6) is shared with the controller, which
/// applies it to a compose one-shot's rendered items
/// ([`crate::privilege`]); it is re-exported here for the inspect parser.
pub use crate::privilege::{
    DOCKER_SOCKETS, MountFact, MountJudgement, PRIVILEGED_HOST_DIRS, PrivilegeFacts, SocketReach,
    covers_host_dir, covers_socket, judge_mounts,
};

/// The privileged capabilities and their matcher (§10.6) live with the
/// policy's capability vocabulary, which the compose content check (§10.4)
/// reads too.
pub use crate::policy::caps::{PRIVILEGED_CAPS, is_privileged_cap};

/// Parse `docker inspect --format INSPECT_FORMAT` output for one container.
///
/// # Errors
///
/// [`ParseError`] unless the output is exactly one template row.
pub fn container_inspect(bytes: &[u8]) -> Result<ContainerInspect, ParseError> {
    container_inspect_with(bytes, &|_| SocketReach::No)
}

/// As [`container_inspect`], with `exposes` deciding (beyond
/// [`covers_socket`]) whether a mount source reaches a daemon socket — the
/// runner passes one that follows root-owned links on the host.
///
/// `privileged` (§10.6) is true when any of these holds:
///
/// - `HostConfig.Privileged`;
/// - `HostConfig.PidMode` is `host`, or `HostConfig.NetworkMode` is `host`;
/// - `HostConfig.CapAdd` holds one of [`PRIVILEGED_CAPS`] ([`is_privileged_cap`]);
/// - `HostConfig.Devices` maps any device;
/// - a mount, writable or not, is a daemon socket or a directory holding one
///   ([`covers_socket`], or `exposes` says [`SocketReach::Yes`]);
/// - a writable bind mount's source is at, beneath or above one of
///   [`PRIVILEGED_HOST_DIRS`], or reaches a `.ssh` directory
///   ([`covers_host_dir`], as written: no link is followed for this rule).
///   A docker `volume` mount is not judged by this rule (its `Source` is
///   docker's own `/var/lib/docker/volumes/<name>/_data`); a mount of any
///   other type, or whose type docker does not report, is judged as a bind.
///
/// # Errors
///
/// As [`container_inspect`].
pub fn container_inspect_with(
    bytes: &[u8],
    exposes: &dyn Fn(&str) -> SocketReach,
) -> Result<ContainerInspect, ParseError> {
    let mut lines: Vec<InspectLine> = json_lines("docker inspect", bytes)?;
    if lines.len() != 1 {
        return Err(ParseError {
            what: "docker inspect",
            line: lines.len(),
            detail: "expected exactly one container".into(),
        });
    }
    let l = lines.remove(0);
    let mounts = judge_mounts(
        l.mounts.iter().flatten().map(|m| MountFact {
            source: &m.source,
            writable_bind: m.rw && m.judged_as_bind(),
        }),
        exposes,
    );
    let privileged = PrivilegeFacts {
        privileged: l.privileged,
        host_pid: l.pid_mode == "host",
        host_network: l.network_mode == "host",
        privileged_cap: l.cap_add.iter().flatten().any(|c| is_privileged_cap(c)),
        devices: l.devices.as_ref().is_some_and(|d| !d.is_empty()),
    }
    .is_privileged(&mounts);
    Ok(ContainerInspect {
        unjudged_mounts: mounts.unjudged,
        id: l.id,
        name: l.name.strip_prefix('/').unwrap_or(&l.name).to_string(),
        image_id: l.image,
        image_ref: l.config_image,
        state: l.state,
        pid: u32::try_from(l.pid).unwrap_or(0),
        privileged,
        labels: l
            .labels
            .unwrap_or_default()
            .into_iter()
            .filter(|(k, _)| k.starts_with("com.docker.compose."))
            .collect(),
    })
}

/// One container as seeding a baseline reads it ([`BASELINE_FORMAT`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContainerBaseline {
    pub id: String,
    /// The compose project and service labels; `None` when absent.
    pub project: Option<String>,
    pub service: Option<String>,
    /// A one-off container (`docker compose run`).
    pub oneoff: bool,
    /// `State.Running`; a row without it is not running.
    pub running: bool,
    pub privileged: bool,
    pub cap_add: Vec<String>,
    pub network_mode: String,
    pub pid_mode: String,
    pub ipc_mode: String,
    pub uts_mode: String,
    pub cgroupns_mode: String,
    pub userns_mode: String,
    pub security_opt: Vec<String>,
    /// Each mapped device's `PathOnHost`.
    pub devices: Vec<String>,
    pub device_cgroup_rules: Vec<String>,
    /// `LogConfig.Type` (empty when docker reports none) and the keys of
    /// `LogConfig.Config`.
    pub log_driver: String,
    pub log_options: Vec<String>,
    pub group_add: Vec<String>,
    pub mounts: Vec<BaselineMount>,
    /// The names of the networks it is attached to.
    pub networks: Vec<String>,
}

/// One mount of a [`ContainerBaseline`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BaselineMount {
    /// docker's mount type (`bind`, `volume`, `tmpfs`, ...).
    pub kind: String,
    pub source: String,
    /// A volume's name.
    pub name: String,
    pub rw: bool,
}

#[derive(Deserialize)]
struct BaselineLine {
    id: String,
    #[serde(default)]
    running: bool,
    #[serde(default)]
    privileged: bool,
    #[serde(default)]
    cap_add: Option<Vec<String>>,
    #[serde(default)]
    network_mode: String,
    #[serde(default)]
    pid_mode: String,
    #[serde(default)]
    ipc_mode: String,
    #[serde(default)]
    uts_mode: String,
    #[serde(default)]
    cgroupns_mode: String,
    #[serde(default)]
    userns_mode: String,
    #[serde(default)]
    security_opt: Option<Vec<String>>,
    #[serde(default)]
    devices: Option<Vec<DeviceLine>>,
    #[serde(default)]
    device_cgroup_rules: Option<Vec<String>>,
    #[serde(default)]
    log_config: Option<LogConfigLine>,
    #[serde(default)]
    group_add: Option<Vec<String>>,
    #[serde(default)]
    mounts: Option<Vec<BaselineMountLine>>,
    #[serde(default)]
    networks: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
struct DeviceLine {
    #[serde(rename = "PathOnHost", default)]
    path_on_host: String,
}

#[derive(Deserialize)]
struct LogConfigLine {
    #[serde(rename = "Type", default)]
    kind: String,
    #[serde(rename = "Config", default)]
    config: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
struct BaselineMountLine {
    #[serde(rename = "Type", default)]
    kind: String,
    #[serde(rename = "Source", default)]
    source: String,
    #[serde(rename = "Name", default)]
    name: String,
    /// A mount whose `RW` docker does not report counts as writable.
    #[serde(rename = "RW", default = "crate::policy::schema::default_true")]
    rw: bool,
}

/// Parse `docker inspect --format BASELINE_FORMAT` output: one row per
/// container.
///
/// # Errors
///
/// [`ParseError`] for a row that does not parse.
pub fn container_baselines(bytes: &[u8]) -> Result<Vec<ContainerBaseline>, ParseError> {
    let lines: Vec<BaselineLine> = json_lines("docker inspect", bytes)?;
    Ok(lines
        .into_iter()
        .map(|l| {
            let labels = l.labels.unwrap_or_default();
            let (log_driver, log_options) = match l.log_config {
                Some(c) => (c.kind, c.config.unwrap_or_default().into_keys().collect()),
                None => (String::new(), Vec::new()),
            };
            ContainerBaseline {
                id: l.id,
                project: labels.get(COMPOSE_PROJECT_LABEL).cloned(),
                service: labels.get("com.docker.compose.service").cloned(),
                oneoff: labels
                    .get("com.docker.compose.oneoff")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true")),
                running: l.running,
                privileged: l.privileged,
                cap_add: l.cap_add.unwrap_or_default(),
                network_mode: l.network_mode,
                pid_mode: l.pid_mode,
                ipc_mode: l.ipc_mode,
                uts_mode: l.uts_mode,
                cgroupns_mode: l.cgroupns_mode,
                userns_mode: l.userns_mode,
                security_opt: l.security_opt.unwrap_or_default(),
                devices: l
                    .devices
                    .into_iter()
                    .flatten()
                    .map(|d| d.path_on_host)
                    .filter(|p| !p.is_empty())
                    .collect(),
                device_cgroup_rules: l.device_cgroup_rules.unwrap_or_default(),
                log_driver,
                log_options,
                group_add: l.group_add.unwrap_or_default(),
                mounts: l
                    .mounts
                    .into_iter()
                    .flatten()
                    .map(|m| BaselineMount {
                        kind: m.kind,
                        source: m.source,
                        name: m.name,
                        rw: m.rw,
                    })
                    .collect(),
                networks: l.networks.unwrap_or_default().into_keys().collect(),
            }
        })
        .collect())
}

#[derive(Deserialize)]
struct DetailLine {
    id: String,
    name: String,
    config_image: String,
    restart_count: u64,
    state: StateLine,
    #[serde(default)]
    env: Option<Vec<String>>,
    #[serde(default)]
    mounts: Option<Vec<DetailMountLine>>,
    #[serde(default)]
    networks: Option<BTreeMap<String, NetworkLine>>,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    restart_policy: Option<RestartPolicyLine>,
}

#[derive(Deserialize)]
struct StateLine {
    #[serde(rename = "Status")]
    status: String,
    #[serde(rename = "ExitCode", default)]
    exit_code: i64,
    #[serde(rename = "StartedAt", default)]
    started_at: String,
    #[serde(rename = "FinishedAt", default)]
    finished_at: String,
    #[serde(rename = "OOMKilled", default)]
    oom_killed: bool,
    /// Docker's message for a failed start; empty otherwise.
    #[serde(rename = "Error", default)]
    error: String,
    /// Absent (or `null`) without a healthcheck.
    #[serde(rename = "Health", default)]
    health: Option<HealthLine>,
}

#[derive(Deserialize)]
struct HealthLine {
    #[serde(rename = "Status")]
    status: String,
    #[serde(rename = "FailingStreak", default)]
    failing_streak: u64,
    #[serde(rename = "Log", default)]
    log: Option<Vec<ProbeLine>>,
}

#[derive(Deserialize)]
struct ProbeLine {
    #[serde(rename = "Start", default)]
    start: String,
    #[serde(rename = "End", default)]
    end: String,
    #[serde(rename = "ExitCode", default)]
    exit_code: i64,
    #[serde(rename = "Output", default)]
    output: String,
}

#[derive(Deserialize)]
struct DetailMountLine {
    #[serde(rename = "Type", default)]
    kind: String,
    #[serde(rename = "Source", default)]
    source: String,
    #[serde(rename = "Destination", default)]
    destination: String,
    /// A mount whose `RW` docker does not report counts as writable.
    #[serde(rename = "RW", default = "crate::policy::schema::default_true")]
    rw: bool,
}

#[derive(Deserialize)]
struct NetworkLine {
    #[serde(rename = "IPAddress", default)]
    ip: String,
    #[serde(rename = "Aliases", default)]
    aliases: Option<Vec<String>>,
    /// Docker Engine 28 and newer.
    #[serde(rename = "GwPriority", default)]
    gw_priority: Option<i64>,
}

#[derive(Deserialize)]
struct RestartPolicyLine {
    #[serde(rename = "Name", default)]
    name: String,
}

/// `s` cut to at most [`DETAIL_VALUE_MAX`] bytes at a character boundary,
/// and whether it was cut. Nothing else is changed: no trimming.
fn bounded(mut s: String) -> (String, bool) {
    if s.len() <= DETAIL_VALUE_MAX {
        return (s, false);
    }
    let mut end = DETAIL_VALUE_MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    (s, true)
}

/// Parse `docker inspect --format DETAIL_FORMAT` output for one container.
///
/// Kept: the id, the name (without docker's leading `/`), `.Config.Image`;
/// `.State`'s status, exit code, start and finish times, `OOMKilled` and
/// `Error` (a failed start's message, cut at [`DETAIL_VALUE_MAX`] bytes, which
/// sets the detail's `truncated`), with `.RestartCount`; `.State.Health`
/// (status, failing streak, the newest [`DETAIL_HEALTH_LOG_MAX`] probes);
/// `.Config.Env` split at the first `=`;
/// each mount's type, source, destination and `RW`; each network's name,
/// address and aliases; the `com.docker.compose.*` labels; the restart
/// policy's name. Each list keeps its first [`DETAIL_LIST_MAX`] entries and
/// each string its first [`DETAIL_VALUE_MAX`] bytes, marked where cut.
///
/// # Errors
///
/// [`ParseError`] unless the output is exactly one template row.
pub fn container_detail(bytes: &[u8]) -> Result<ContainerDetail, ParseError> {
    let mut lines: Vec<DetailLine> = json_lines("docker inspect", bytes)?;
    if lines.len() != 1 {
        return Err(ParseError {
            what: "docker inspect",
            line: lines.len(),
            detail: "expected exactly one container".into(),
        });
    }
    let l = lines.remove(0);
    let env_all = l.env.unwrap_or_default();
    let mounts_all = l.mounts.unwrap_or_default();
    let networks_all = l.networks.unwrap_or_default();
    let labels_all: BTreeMap<String, String> = l
        .labels
        .unwrap_or_default()
        .into_iter()
        .filter(|(k, _)| k.starts_with("com.docker.compose."))
        .collect();
    let mut cut = [
        env_all.len(),
        mounts_all.len(),
        networks_all.len(),
        labels_all.len(),
    ]
    .iter()
    .any(|n| *n > DETAIL_LIST_MAX);
    let (state_error, error_cut) = bounded(l.state.error);
    cut |= error_cut;

    let env = env_all
        .into_iter()
        .take(DETAIL_LIST_MAX)
        .map(|e| {
            let (name, value) = match e.split_once('=') {
                Some((n, v)) => (n.to_string(), v.to_string()),
                None => (e, String::new()),
            };
            let (name, a) = bounded(name);
            let (value, b) = bounded(value);
            EnvVar {
                name,
                value,
                truncated: a || b,
                withheld: false,
            }
        })
        .collect();

    let mut bound = |s: String| {
        let (s, c) = bounded(s);
        cut |= c;
        s
    };
    let mounts = mounts_all
        .into_iter()
        .take(DETAIL_LIST_MAX)
        .map(|m| DetailMount {
            kind: bound(m.kind),
            source: bound(m.source),
            destination: bound(m.destination),
            rw: m.rw,
        })
        .collect();
    let mut aliases_over = false;
    let networks = networks_all
        .into_iter()
        .take(DETAIL_LIST_MAX)
        .map(|(name, n)| {
            let aliases = n.aliases.unwrap_or_default();
            aliases_over |= aliases.len() > DETAIL_LIST_MAX;
            DetailNetwork {
                gw_priority: n.gw_priority,
                name: bound(name),
                ip: bound(n.ip),
                aliases: aliases
                    .into_iter()
                    .take(DETAIL_LIST_MAX)
                    .map(&mut bound)
                    .collect(),
            }
        })
        .collect();
    let labels = labels_all
        .into_iter()
        .take(DETAIL_LIST_MAX)
        .map(|(k, v)| (bound(k), bound(v)))
        .collect();
    cut |= aliases_over;

    let health = l.state.health.map(|h| {
        let mut log = h.log.unwrap_or_default();
        let skip = log.len().saturating_sub(DETAIL_HEALTH_LOG_MAX);
        DetailHealth {
            status: h.status,
            failing_streak: h.failing_streak,
            log: log
                .drain(skip..)
                .map(|p| {
                    let (output, truncated) = bounded(p.output);
                    HealthProbe {
                        start: p.start,
                        end: p.end,
                        exit_code: p.exit_code,
                        output,
                        truncated,
                    }
                })
                .collect(),
        }
    });

    Ok(ContainerDetail {
        redactions: 0,
        scrub_incomplete: false,
        id: l.id,
        name: l.name.strip_prefix('/').unwrap_or(&l.name).to_string(),
        image_ref: l.config_image,
        state: DetailState {
            status: l.state.status,
            exit_code: l.state.exit_code,
            restart_count: l.restart_count,
            started_at: l.state.started_at,
            finished_at: l.state.finished_at,
            oom_killed: l.state.oom_killed,
            error: state_error,
        },
        health,
        env,
        env_withheld: 0,
        mounts,
        networks,
        labels,
        restart_policy: l.restart_policy.map(|r| r.name).unwrap_or_default(),
        truncated: cut,
    })
}

/// One container of the pid map: its id and name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerInfo {
    pub id: String,
    /// Without docker's leading `/`.
    pub name: String,
}

#[derive(Deserialize)]
struct PidLine {
    pid: i64,
    id: String,
    name: String,
}

/// Parse `docker inspect --format PID_FORMAT` output: running containers'
/// main pids. A pid of 0 (not running) is left out.
///
/// # Errors
///
/// [`ParseError`].
pub fn pids(bytes: &[u8]) -> Result<Vec<(u32, ContainerInfo)>, ParseError> {
    let lines: Vec<PidLine> = json_lines("docker inspect", bytes)?;
    Ok(lines
        .into_iter()
        .filter_map(|l| {
            let pid = u32::try_from(l.pid).ok().filter(|p| *p > 0)?;
            Some((
                pid,
                ContainerInfo {
                    name: l.name.strip_prefix('/').unwrap_or(&l.name).to_string(),
                    id: l.id,
                },
            ))
        })
        .collect())
}

#[derive(Deserialize)]
struct ImageLine {
    id: String,
    #[serde(default)]
    repo_digests: Option<Vec<String>>,
    os: String,
    arch: String,
    #[serde(default)]
    variant: Option<String>,
    #[serde(default)]
    healthcheck: Option<HealthcheckLine>,
}

#[derive(Deserialize)]
struct HealthcheckLine {
    #[serde(rename = "Test", default)]
    test: Option<Vec<String>>,
    #[serde(rename = "Interval", default)]
    interval: i64,
    #[serde(rename = "Timeout", default)]
    timeout: i64,
    #[serde(rename = "StartPeriod", default)]
    start_period: i64,
    #[serde(rename = "Retries", default)]
    retries: i64,
}

/// Parse `docker image inspect --format IMAGE_FORMAT` output.
///
/// # Errors
///
/// [`ParseError`] unless the output is exactly one row.
pub fn image_inspect(bytes: &[u8]) -> Result<ImageInspect, ParseError> {
    let mut lines: Vec<ImageLine> = json_lines("docker image inspect", bytes)?;
    if lines.len() != 1 {
        return Err(ParseError {
            what: "docker image inspect",
            line: lines.len(),
            detail: "expected exactly one image".into(),
        });
    }
    let l = lines.remove(0);
    Ok(ImageInspect {
        id: l.id,
        repo_digests: l.repo_digests.unwrap_or_default(),
        os: l.os,
        arch: l.arch,
        variant: l.variant.and_then(non_empty),
        healthcheck: l.healthcheck.and_then(|h| {
            let test = h.test.unwrap_or_default();
            (!test.is_empty()).then_some(crate::proto::docker_ops::ImageHealthcheck {
                test,
                interval: h.interval,
                timeout: h.timeout,
                start_period: h.start_period,
                retries: h.retries,
            })
        }),
    })
}

#[derive(Deserialize)]
struct ImageLsLine {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "Repository")]
    repository: String,
    #[serde(rename = "Tag")]
    tag: String,
    #[serde(rename = "Digest", default)]
    digest: String,
    #[serde(rename = "CreatedAt")]
    created_at: String,
    #[serde(rename = "Size")]
    size: String,
}

/// Parse `docker image ls --no-trunc --digests --format '{{json .}}'`.
///
/// # Errors
///
/// [`ParseError`].
pub fn image_ls(bytes: &[u8]) -> Result<Vec<ImageRow>, ParseError> {
    let lines: Vec<ImageLsLine> = json_lines("docker image ls", bytes)?;
    Ok(lines
        .into_iter()
        .map(|l| ImageRow {
            id: l.id,
            repository: l.repository,
            tag: l.tag,
            digest: l.digest,
            created_at: l.created_at,
            size: l.size,
        })
        .collect())
}

#[derive(Deserialize)]
struct DfLine {
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "TotalCount")]
    total: String,
    #[serde(rename = "Active")]
    active: String,
    #[serde(rename = "Size")]
    size: String,
    #[serde(rename = "Reclaimable")]
    reclaimable: String,
}

/// Parse `docker system df --format '{{json .}}'`.
///
/// # Errors
///
/// [`ParseError`] for a row of an unknown type.
pub fn df(bytes: &[u8]) -> Result<DfResult, ParseError> {
    let lines: Vec<DfLine> = json_lines("docker system df", bytes)?;
    let mut out = DfResult::default();
    for (i, l) in lines.into_iter().enumerate() {
        let row = DfRow {
            total: l.total,
            active: l.active,
            size: l.size,
            reclaimable: l.reclaimable,
        };
        match l.kind.as_str() {
            "Images" => out.images = row,
            "Containers" => out.containers = row,
            "Local Volumes" => out.volumes = row,
            "Build Cache" => out.build_cache = row,
            other => {
                return Err(ParseError {
                    what: "docker system df",
                    line: i + 1,
                    detail: format!("unknown type {other:?}"),
                });
            }
        }
    }
    Ok(out)
}

/// Parse `docker image prune -f` output: `deleted: <id>` and
/// `untagged: <ref>` lines, and `Total reclaimed space: <size>`. Other lines
/// (the `Deleted Images:` heading, blank lines) carry nothing.
///
/// # Errors
///
/// [`ParseError`] when the output is not UTF-8.
pub fn image_prune(bytes: &[u8]) -> Result<ImagePruneResult, ParseError> {
    let mut out = ImagePruneResult {
        deleted: Vec::new(),
        untagged: Vec::new(),
        space_reclaimed: String::new(),
    };
    for l in utf8("docker image prune", bytes)?.lines() {
        if let Some(v) = l.strip_prefix("deleted: ") {
            out.deleted.push(v.to_string());
        } else if let Some(v) = l.strip_prefix("untagged: ") {
            out.untagged.push(v.to_string());
        } else if let Some(v) = l.strip_prefix("Total reclaimed space: ") {
            out.space_reclaimed = v.to_string();
        }
    }
    Ok(out)
}

/// Parse `docker volume ls --format VOLUME_LS_FORMAT`.
///
/// # Errors
///
/// [`ParseError`] for a row that is not a JSON string or not a valid name.
pub fn volume_names(bytes: &[u8]) -> Result<Vec<VolumeName>, ParseError> {
    let names: Vec<String> = json_lines("docker volume ls", bytes)?;
    names
        .into_iter()
        .enumerate()
        .map(|(i, n)| {
            VolumeName::parse(&n).ok_or_else(|| ParseError {
                what: "docker volume ls",
                line: i + 1,
                detail: "not a volume name".into(),
            })
        })
        .collect()
}

/// An existing volume's driver, options and labels (`docker volume
/// inspect`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VolumeInfo {
    pub name: String,
    pub driver: String,
    #[serde(default)]
    pub options: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub labels: Option<BTreeMap<String, String>>,
}

/// The label compose marks a volume it created with, naming its project.
pub const COMPOSE_PROJECT_LABEL: &str = "com.docker.compose.project";

impl VolumeInfo {
    /// The compose project that created the volume, by its label.
    pub fn compose_project(&self) -> Option<&str> {
        self.labels
            .as_ref()?
            .get(COMPOSE_PROJECT_LABEL)
            .map(String::as_str)
    }
}

/// The label compose marks a volume it created with, naming the volume's
/// key in the compose file.
pub const COMPOSE_VOLUME_LABEL: &str = "com.docker.compose.volume";

impl VolumeInfo {
    /// The value of label `key`.
    pub fn label(&self, key: &str) -> Option<&str> {
        self.labels.as_ref()?.get(key).map(String::as_str)
    }
}

/// Parse `docker volume inspect --format VOLUME_INSPECT_FORMAT`.
///
/// # Errors
///
/// [`ParseError`].
pub fn volume_inspect(bytes: &[u8]) -> Result<Vec<VolumeInfo>, ParseError> {
    json_lines("docker volume inspect", bytes)
}

/// `docker ps -a --no-trunc --format`: each container's names, state and
/// mounted volume names (docker prints a bind mount's source path in the
/// same field).
pub const VOLUME_USERS_FORMAT: &str =
    r#"{"names":{{json .Names}},"state":{{json .State}},"mounts":{{json .Mounts}}}"#;

/// One container and the mounts docker lists for it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct VolumeUserLine {
    /// `.Names`, comma-separated as docker prints them.
    pub names: String,
    pub state: String,
    /// `.Mounts`, comma-separated: volume names and bind-mount paths.
    pub mounts: String,
}

impl VolumeUserLine {
    /// The container's first name.
    pub fn name(&self) -> &str {
        self.names.split(',').next().unwrap_or_default()
    }

    pub fn running(&self) -> bool {
        self.state == "running"
    }

    /// Whether `volume` is one of the mounts. A bind mount's source is an
    /// absolute path and a volume name never starts with `/`, so a name
    /// matches only a volume mount; a path that merely contains a comma
    /// can at worst make a volume look referenced, never the reverse.
    pub fn mounts_volume(&self, volume: &str) -> bool {
        self.mounts.split(',').any(|m| m == volume)
    }
}

/// Parse `docker ps --format VOLUME_USERS_FORMAT` output.
///
/// # Errors
///
/// [`ParseError`].
pub fn volume_users(bytes: &[u8]) -> Result<Vec<VolumeUserLine>, ParseError> {
    json_lines("docker ps", bytes)
}

/// Volume sizes from `docker system df -v --format json`, by volume name,
/// as docker prints them. Best effort: output of any other shape yields no
/// sizes, never an error (the size is a convenience, not a decision input).
pub fn volume_sizes(bytes: &[u8]) -> BTreeMap<String, String> {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return BTreeMap::new();
    };
    v.get("Volumes")
        .and_then(|a| a.as_array())
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let name = row.get("Name")?.as_str()?;
            let size = row.get("Size")?.as_str()?;
            Some((name.to_string(), size.to_string()))
        })
        .collect()
}

/// One container of a compose project, as [`CONFIG_HASH_FORMAT`] renders
/// it: the config hash compose recorded when it created the container.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ContainerHash {
    /// `.Names`, comma-separated as docker prints them.
    pub names: String,
    pub service: String,
    /// `True` for a `compose run` one-off container.
    pub oneoff: String,
    pub config_hash: String,
    /// `.Image`: the reference the container was created from (an image id
    /// when that image is gone).
    #[serde(default)]
    pub image: String,
}

/// Parse `docker ps --format CONFIG_HASH_FORMAT` output.
///
/// # Errors
///
/// [`ParseError`].
pub fn container_hashes(bytes: &[u8]) -> Result<Vec<ContainerHash>, ParseError> {
    json_lines("docker ps", bytes)
}

/// Parse `docker network ls --format NETWORK_LS_FORMAT`.
///
/// # Errors
///
/// [`ParseError`] for a row that is not a JSON string or not a valid name.
pub fn network_names(bytes: &[u8]) -> Result<Vec<NetworkName>, ParseError> {
    let names: Vec<String> = json_lines("docker network ls", bytes)?;
    names
        .into_iter()
        .enumerate()
        .map(|(i, n)| {
            NetworkName::parse(&n).ok_or_else(|| ParseError {
                what: "docker network ls",
                line: i + 1,
                detail: "not a network name".into(),
            })
        })
        .collect()
}

/// An existing network's driver, options and labels (`docker network
/// inspect`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NetworkInfo {
    pub name: String,
    pub driver: String,
    #[serde(default)]
    pub options: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub labels: Option<BTreeMap<String, String>>,
}

impl NetworkInfo {
    /// The compose project that created the network, by its label.
    pub fn compose_project(&self) -> Option<&str> {
        self.labels
            .as_ref()?
            .get(COMPOSE_PROJECT_LABEL)
            .map(String::as_str)
    }
}

/// `docker network inspect --format` for [`network_detail`]: what decides
/// whether compose would recreate a network.
pub const NETWORK_DETAIL_FORMAT: &str = r#"{"name":{{json .Name}},"driver":{{json .Driver}},"internal":{{json .Internal}},"attachable":{{json .Attachable}},"enable_ipv6":{{json .EnableIPv6}},"options":{{json .Options}},"labels":{{json .Labels}},"ipam":{{json .IPAM}}}"#;

#[derive(Deserialize)]
struct NetworkDetailLine {
    name: String,
    driver: String,
    #[serde(default)]
    internal: bool,
    #[serde(default)]
    attachable: bool,
    #[serde(default)]
    enable_ipv6: bool,
    #[serde(default)]
    options: Option<BTreeMap<String, String>>,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    ipam: Option<IpamLine>,
}

#[derive(Deserialize)]
struct IpamLine {
    #[serde(rename = "Driver", default)]
    driver: String,
    #[serde(rename = "Config", default)]
    config: Option<Vec<IpamConfigLine>>,
}

#[derive(Deserialize)]
struct IpamConfigLine {
    #[serde(rename = "Subnet", default)]
    subnet: String,
    #[serde(rename = "Gateway", default)]
    gateway: String,
    #[serde(rename = "IPRange", default)]
    ip_range: String,
}

/// Parse `docker network inspect --format NETWORK_DETAIL_FORMAT`: each
/// network's name and its definition, compose's own labels set apart (the
/// `com.docker.compose.project` label becomes
/// [`LiveNetwork::project`](crate::proto::docker_ops::LiveNetwork)). An empty
/// IPAM field is absent.
///
/// # Errors
///
/// [`ParseError`].
pub fn network_detail(
    bytes: &[u8],
) -> Result<Vec<(String, crate::proto::docker_ops::LiveNetwork)>, ParseError> {
    use crate::proto::docker_ops::{IpamPool, LiveNetwork, NetworkSpec};
    let lines: Vec<NetworkDetailLine> = json_lines("docker network inspect", bytes)?;
    let some = |v: String| (!v.is_empty()).then_some(v);
    Ok(lines
        .into_iter()
        .map(|l| {
            let mut labels = l.labels.unwrap_or_default();
            let project = labels.get(COMPOSE_PROJECT_LABEL).cloned();
            labels.retain(|k, _| !k.starts_with("com.docker.compose."));
            let (ipam_driver, ipam) = match l.ipam {
                Some(i) => (
                    some(i.driver),
                    i.config
                        .unwrap_or_default()
                        .into_iter()
                        .map(|c| IpamPool {
                            subnet: some(c.subnet),
                            gateway: some(c.gateway),
                            ip_range: some(c.ip_range),
                        })
                        .collect(),
                ),
                None => (None, Vec::new()),
            };
            (
                l.name,
                LiveNetwork {
                    spec: NetworkSpec {
                        driver: Some(l.driver),
                        internal: Some(l.internal),
                        attachable: Some(l.attachable),
                        enable_ipv6: Some(l.enable_ipv6),
                        options: l.options.unwrap_or_default(),
                        ipam_driver,
                        ipam,
                        labels,
                    },
                    project,
                },
            )
        })
        .collect())
}

/// Parse `docker network inspect --format NETWORK_INSPECT_FORMAT`.
///
/// # Errors
///
/// [`ParseError`].
pub fn network_inspect(bytes: &[u8]) -> Result<Vec<NetworkInfo>, ParseError> {
    json_lines("docker network inspect", bytes)
}

/// `docker network inspect --format` for `docker.networks`: what a network
/// is and who is attached. Every field is one the network inspect struct
/// always has.
pub const NETWORKS_FORMAT: &str = concat!(
    r#"{"name":{{json .Name}},"id":{{json .Id}},"driver":{{json .Driver}},"#,
    r#""internal":{{json .Internal}},"ipam":{{json .IPAM.Config}},"#,
    r#""labels":{{json .Labels}},"containers":{{json .Containers}}}"#
);

/// `docker ps --format` for `docker.container_labels`: id, names, and each
/// [`WellKnownLabel`] fetched on its own with `.Label` (a fixed set; no
/// other label is read).
pub const LABELS_FORMAT: &str = concat!(
    r#"{"id":{{json .ID}},"names":{{json .Names}},"#,
    r#""traefik_enable":{{json (.Label "traefik.enable")}},"#,
    r#""traefik_docker_network":{{json (.Label "traefik.docker.network")}},"#,
    r#""compose_project":{{json (.Label "com.docker.compose.project")}},"#,
    r#""compose_service":{{json (.Label "com.docker.compose.service")}},"#,
    r#""compose_config_hash":{{json (.Label "com.docker.compose.config-hash")}}}"#
);

#[derive(Deserialize)]
struct EndpointLine {
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "IPv4Address", default)]
    ipv4: String,
}

#[derive(Deserialize)]
struct NetworksLine {
    name: String,
    id: String,
    driver: String,
    internal: bool,
    #[serde(default)]
    ipam: Option<Vec<IpamConfigLine>>,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    containers: Option<BTreeMap<String, EndpointLine>>,
}

/// Parse `docker network inspect --format NETWORKS_FORMAT`: one row per
/// network, its members sorted by container name and cut at
/// `members_max`.
///
/// # Errors
///
/// [`ParseError`].
pub fn networks(bytes: &[u8], members_max: usize) -> Result<Vec<NetworkRow>, ParseError> {
    let lines: Vec<NetworksLine> = json_lines("docker network inspect", bytes)?;
    Ok(lines
        .into_iter()
        .map(|l| {
            let mut members: Vec<NetworkMember> = l
                .containers
                .unwrap_or_default()
                .into_values()
                .map(|e| NetworkMember {
                    container: e.name.strip_prefix('/').unwrap_or(&e.name).to_string(),
                    ipv4: non_empty(e.ipv4),
                })
                .collect();
            members.sort_by(|a, b| a.container.cmp(&b.container));
            let members_truncated = members.len() > members_max;
            members.truncate(members_max);
            NetworkRow {
                name: l.name,
                id: l.id,
                driver: l.driver,
                internal: l.internal,
                subnets: l
                    .ipam
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|c| non_empty(c.subnet))
                    .collect(),
                labels: l.labels.unwrap_or_default(),
                members,
                members_truncated,
            }
        })
        .collect())
}

#[derive(Deserialize)]
struct LabelsLine {
    id: String,
    names: String,
    traefik_enable: String,
    traefik_docker_network: String,
    compose_project: String,
    compose_service: String,
    compose_config_hash: String,
}

/// One container as [`LABELS_FORMAT`] renders it: every
/// [`WellKnownLabel`] it carries (an empty value is absent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabelsEntry {
    pub id: ContainerId,
    /// The first of `.Names`.
    pub name: String,
    pub labels: BTreeMap<WellKnownLabel, String>,
}

/// Parse `docker ps --format LABELS_FORMAT`.
///
/// # Errors
///
/// [`ParseError`] for a row that is not the template's JSON, or an id that
/// is not 64 hex characters.
pub fn container_labels(bytes: &[u8]) -> Result<Vec<LabelsEntry>, ParseError> {
    let lines: Vec<LabelsLine> = json_lines("docker ps", bytes)?;
    lines
        .into_iter()
        .enumerate()
        .map(|(i, l)| {
            let id = ContainerId::parse(&l.id).ok_or_else(|| ParseError {
                what: "docker ps",
                line: i + 1,
                detail: "id is not 64 lowercase hex characters".into(),
            })?;
            let labels = [
                (WellKnownLabel::TraefikEnable, l.traefik_enable),
                (
                    WellKnownLabel::TraefikDockerNetwork,
                    l.traefik_docker_network,
                ),
                (WellKnownLabel::ComposeProject, l.compose_project),
                (WellKnownLabel::ComposeService, l.compose_service),
                (WellKnownLabel::ComposeConfigHash, l.compose_config_hash),
            ]
            .into_iter()
            .filter(|(_, v)| !v.is_empty())
            .collect();
            Ok(LabelsEntry {
                id,
                name: l.names.split(',').next().unwrap_or_default().to_string(),
                labels,
            })
        })
        .collect()
}

#[derive(Deserialize)]
struct ComposePsLine {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Service")]
    service: String,
    #[serde(rename = "State")]
    state: String,
    #[serde(rename = "Image", default)]
    image: String,
}

/// Parse `docker compose ps --format json`: one JSON array (older compose)
/// or one object per line (compose 2.21 and later).
///
/// # Errors
///
/// [`ParseError`].
pub fn compose_ps(bytes: &[u8]) -> Result<Vec<ComposePsRow>, ParseError> {
    let text = utf8("docker compose ps", bytes)?;
    let lines: Vec<ComposePsLine> = if text.starts_with('[') {
        serde_json::from_str(text).map_err(|e| ParseError {
            what: "docker compose ps",
            line: 1,
            detail: e.to_string(),
        })?
    } else {
        json_lines("docker compose ps", bytes)?
    };
    Ok(lines
        .into_iter()
        .map(|l| ComposePsRow {
            name: l.name,
            service: l.service,
            state: l.state,
            image: l.image,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_detail_sets_compose_labels_apart_and_drops_empty_ipam_fields() {
        let out = concat!(
            r#"{"name":"net-internet","driver":"bridge","internal":false,"attachable":false,"enable_ipv6":false,"#,
            r#""options":{"com.docker.network.bridge.enable_icc":"false"},"#,
            r#""labels":{"com.docker.compose.project":"traefik","com.docker.compose.network":"net-internet","owner":"traefik"},"#,
            r#""ipam":{"Driver":"default","Options":null,"Config":[{"Subnet":"198.19.129.0/24","Gateway":"198.19.129.1"}]}}"#,
            "\n",
            r#"{"name":"bare","driver":"bridge","internal":true,"attachable":true,"enable_ipv6":false,"options":null,"labels":null,"ipam":{"Driver":"default","Config":[]}}"#,
            "\n",
        );
        let nets = network_detail(out.as_bytes()).unwrap();
        assert_eq!(nets.len(), 2);
        let (name, live) = &nets[0];
        assert_eq!(name, "net-internet");
        assert_eq!(live.project.as_deref(), Some("traefik"));
        assert_eq!(live.spec.labels.len(), 1, "{:?}", live.spec.labels);
        assert_eq!(live.spec.labels["owner"], "traefik");
        assert_eq!(live.spec.internal, Some(false));
        assert_eq!(live.spec.ipam.len(), 1);
        assert_eq!(live.spec.ipam[0].subnet.as_deref(), Some("198.19.129.0/24"));
        assert_eq!(live.spec.ipam[0].gateway.as_deref(), Some("198.19.129.1"));
        assert_eq!(live.spec.ipam[0].ip_range, None);
        assert_eq!(
            live.spec.options["com.docker.network.bridge.enable_icc"],
            "false"
        );
        let (_, bare) = &nets[1];
        assert_eq!(bare.project, None);
        assert!(bare.spec.ipam.is_empty() && bare.spec.options.is_empty());
        assert_eq!(bare.spec.internal, Some(true));
    }

    fn id(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    #[test]
    fn ps_rows() {
        let out = format!(
            concat!(
                r#"{{"id":"{a}","names":"web-1","state":"running","status":"Up 2 hours","image":"nginx:1","ports":"0.0.0.0:80->80/tcp, :::80->80/tcp","project":"web","service":"web","working_dir":"/pool1/docker/web","config_files":"/pool1/docker/web/compose.yml,/pool1/docker/web/override.yml"}}"#,
                "\n",
                r#"{{"id":"{b}","names":"solo,x/alias","state":"exited","status":"Exited (0)","image":"busybox","ports":"","project":"","service":"","working_dir":"","config_files":""}}"#,
                "\n"
            ),
            a = id('a'),
            b = id('b')
        );
        let rows = ps(out.as_bytes()).unwrap();
        assert_eq!(rows.len(), 2);
        let w = &rows[0].row;
        assert_eq!(w.name, "web-1");
        assert_eq!(w.ports, ["0.0.0.0:80->80/tcp", ":::80->80/tcp"]);
        assert_eq!(w.project.as_deref(), Some("web"));
        assert_eq!(
            w.config_files.as_deref().unwrap(),
            [
                "/pool1/docker/web/compose.yml",
                "/pool1/docker/web/override.yml"
            ]
        );
        let s = &rows[1];
        assert_eq!(s.names, ["solo", "x/alias"]);
        assert_eq!(s.row.project, None);
        assert!(s.row.ports.is_empty());
        assert!(ps(b"").unwrap().is_empty());
    }

    #[test]
    fn ps_refuses_bad_rows() {
        assert!(ps(b"not json\n").is_err());
        let short = r#"{"id":"abc","names":"x","state":"","status":"","image":"","ports":"","project":"","service":"","working_dir":"","config_files":""}"#;
        assert!(ps(short.as_bytes()).is_err());
        // An empty line is not a row; it is refused, not skipped.
        assert!(ps(b"\n").is_err());
    }

    #[test]
    fn inspect_subset_and_privilege() {
        let row = |extra: &str| {
            format!(
                r#"{{"id":"{}","name":"/web-1","image":"sha256:1","config_image":"nginx:1","state":"running","pid":42,"privileged":false,"pid_mode":"","network_mode":"bridge","cap_add":null,"devices":[],"mounts":[{{"Type":"bind","Source":"/srv/x","Destination":"/x","RW":true}}],"labels":{{"com.docker.compose.project":"web","maintainer":"x"}}{extra}}}"#,
                id('a')
            )
        };
        let i = container_inspect(row("").as_bytes()).unwrap();
        assert_eq!(i.name, "web-1");
        assert_eq!(i.pid, 42);
        assert!(!i.privileged);
        assert_eq!(i.labels.len(), 1, "only compose labels leave");
        let p = row("").replace(r#""privileged":false"#, r#""privileged":true"#);
        assert!(container_inspect(p.as_bytes()).unwrap().privileged);
        let h = row("").replace(r#""pid_mode":"""#, r#""pid_mode":"host""#);
        assert!(container_inspect(h.as_bytes()).unwrap().privileged);
        // The socket, or any directory holding it.
        for sock in DOCKER_SOCKETS
            .iter()
            .copied()
            .chain(["/var/run", "/run", "/var", "/"])
        {
            let s = row("").replace("/srv/x", sock);
            assert!(
                container_inspect(s.as_bytes()).unwrap().privileged,
                "{sock}"
            );
        }
        // Read-only, so only the socket rule judges them (a writable bind
        // beneath `/run` is privileged by the host-directory rule).
        for plain in ["/var/lib/x", "/run/user", "/srv"] {
            let s = row("")
                .replace("/srv/x", plain)
                .replace(r#""RW":true"#, r#""RW":false"#);
            assert!(
                !container_inspect(s.as_bytes()).unwrap().privileged,
                "{plain}"
            );
        }
        // What the runner's host check says counts too (a root-owned link
        // to `/run`).
        let linked = row("").replace("/srv/x", "/srv/dockerrun");
        assert!(
            container_inspect_with(linked.as_bytes(), &|s| if s == "/srv/dockerrun" {
                SocketReach::Yes
            } else {
                SocketReach::No
            })
            .unwrap()
            .privileged
        );
        // A source the walk cannot judge is reported, not called privileged.
        let i = container_inspect_with(linked.as_bytes(), &|_| SocketReach::Unjudged).unwrap();
        assert!(!i.privileged);
        assert_eq!(i.unjudged_mounts, ["/srv/dockerrun"]);
        let nulls = row("")
            .replace(
                r#""mounts":[{"Type":"bind","Source":"/srv/x","Destination":"/x","RW":true}]"#,
                r#""mounts":null"#,
            )
            .replace(r#""devices":[]"#, r#""devices":null"#)
            .replace(
                r#"{"com.docker.compose.project":"web","maintainer":"x"}"#,
                "null",
            );
        let n = container_inspect(nulls.as_bytes()).unwrap();
        assert!(n.labels.is_empty());
        assert!(!n.privileged);
        let two = format!("{}\n{}\n", row(""), row(""));
        assert!(container_inspect(two.as_bytes()).is_err());
        // The network mode is part of the judgement: a row without it is
        // refused, never judged without it.
        let no_net = row("").replace(r#""network_mode":"bridge","#, "");
        assert!(container_inspect(no_net.as_bytes()).is_err());
    }

    /// Host networking, a listed capability (with or without `CAP_`, any
    /// case), any mapped device, and a writable bind at, beneath or above a
    /// sensitive host directory (or reaching a `.ssh`) each make a container
    /// privileged; harmless capabilities, read-only binds of those
    /// directories and unrelated binds do not.
    #[test]
    fn inspect_privilege_beyond_privileged_mode() {
        let row = |net: &str, caps: &str, devices: &str, source: &str, rw: bool| {
            format!(
                r#"{{"id":"{}","name":"/a","image":"sha256:1","config_image":"x","state":"running","pid":1,"privileged":false,"pid_mode":"","network_mode":"{net}","cap_add":{caps},"devices":{devices},"mounts":[{{"Type":"bind","Source":"{source}","Destination":"/m","RW":{rw}}}],"labels":null}}"#,
                id('a')
            )
        };
        let judged = |r: String| container_inspect(r.as_bytes()).expect("parses").privileged;
        assert!(!judged(row("bridge", "null", "null", "/srv/x", true)));
        assert!(!judged(row("default", "[]", "[]", "/srv/x", true)));
        assert!(!judged(row(
            "container:abc",
            "null",
            "null",
            "/srv/x",
            true
        )));
        assert!(judged(row("host", "null", "null", "/srv/x", true)));

        for cap in [
            "SYS_ADMIN",
            "CAP_SYS_ADMIN",
            "cap_sys_ptrace",
            "SYS_MODULE",
            "CAP_DAC_READ_SEARCH",
            "SYS_RAWIO",
            "sys_boot",
            "CAP_DAC_OVERRIDE",
            "BPF",
            "ALL",
        ] {
            let caps = format!(r#"["NET_BIND_SERVICE","{cap}"]"#);
            assert!(
                judged(row("bridge", &caps, "null", "/srv/x", true)),
                "{cap}"
            );
        }
        for cap in [
            "NET_BIND_SERVICE",
            "CAP_CHOWN",
            "NET_ADMIN",
            "NET_RAW",
            "SYS_TIME",
            "SYS_CHROOT",
        ] {
            let caps = format!(r#"["{cap}"]"#);
            assert!(
                !judged(row("bridge", &caps, "null", "/srv/x", true)),
                "{cap}"
            );
        }

        let dev =
            r#"[{"PathOnHost":"/dev/dri","PathInContainer":"/dev/dri","CgroupPermissions":"rwm"}]"#;
        assert!(judged(row("bridge", "null", dev, "/srv/x", true)));

        for dir in [
            "/",
            "/etc",
            "/root",
            "/var",
            "/var/run",
            "/run",
            "/etc/",
            // Beneath a sensitive directory.
            "/etc/ssl/certs",
            "/etc/cron.d",
            "/etc/sudoers.d",
            "/etc/systemd/system",
            "/root/.ssh",
            "/run/user/1000",
            // The kernel's interfaces, boot, /usr, docker's state.
            "/proc",
            "/proc/sys",
            "/sys",
            "/sys/fs/cgroup",
            "/dev",
            "/dev/shm",
            "/boot",
            "/usr",
            "/usr/local/bin",
            "/var/lib",
            "/var/lib/docker",
            "/var/lib/docker/volumes",
            // Users' homes and any `.ssh`.
            "/home",
            "/home/alice",
            "/home/alice/.ssh",
            "/home/alice/.ssh/authorized_keys",
            "/srv/x/.ssh",
        ] {
            assert!(judged(row("bridge", "null", "null", dir, true)), "{dir}");
        }
        // Read-only, the sensitive directories are not this rule's (the
        // socket rule still holds `/run` and its ancestors, read-only too).
        for dir in ["/etc", "/root"] {
            assert!(!judged(row("bridge", "null", "null", dir, false)), "{dir}");
        }
        assert!(judged(row("bridge", "null", "null", "/run", false)));
        for dir in [
            "/root2",
            "/srv/etc",
            "/var/lib/app",
            "/var/lib/dockerx",
            "/usrdata",
            "/home/alice/media",
            "/home/alice/.sshx",
            "/srv/data",
        ] {
            assert!(!judged(row("bridge", "null", "null", dir, true)), "{dir}");
        }
        // A mount whose RW docker did not report counts as writable.
        let no_rw = row("bridge", "null", "null", "/etc", false).replace(r#","RW":false"#, "");
        assert!(judged(no_rw));
        assert!(covers_host_dir("not/absolute"));
    }

    /// The host-directory rule judges bind mounts: a writable named or
    /// anonymous volume (whose `Source` docker reports under
    /// `/var/lib/docker/volumes`) is not privileged, a bind of the same path
    /// is, and a mount whose type docker did not report, or reported as
    /// something unknown, is judged as a bind.
    #[test]
    fn inspect_host_dir_rule_judges_binds_only() {
        let row = |kind: &str, source: &str| {
            format!(
                r#"{{"id":"{}","name":"/a","image":"sha256:1","config_image":"x","state":"running","pid":1,"privileged":false,"pid_mode":"","network_mode":"bridge","cap_add":null,"devices":null,"mounts":[{{{kind}"Source":"{source}","Destination":"/m","RW":true}}],"labels":null}}"#,
                id('a')
            )
        };
        let judged = |r: String| container_inspect(r.as_bytes()).expect("parses").privileged;
        let vol = "/var/lib/docker/volumes/x/_data";
        assert!(!judged(row(r#""Type":"volume","#, vol)));
        assert!(judged(row(r#""Type":"bind","#, vol)));
        assert!(judged(row(r#""Type":"bind","#, "/var/lib/docker")));
        assert!(judged(row("", vol)), "no Type is judged as a bind");
        assert!(judged(row("", "/etc")));
        assert!(judged(row(r#""Type":null,"#, vol)));
        assert!(judged(row(r#""Type":"cluster","#, vol)));
        // A volume does not escape the socket rule.
        assert!(judged(row(r#""Type":"volume","#, "/var/run/docker.sock")));
    }

    /// A `DETAIL_FORMAT` row as docker renders it: `state`, `env`, `mounts`
    /// and `networks` spliced in raw.
    fn detail_row(state: &str, env: &str, mounts: &str, networks: &str) -> String {
        format!(
            r#"{{"id":"{}","name":"/web-1","config_image":"nginx:1","restart_count":3,"state":{state},"env":{env},"mounts":{mounts},"networks":{networks},"labels":{{"com.docker.compose.project":"web","other":"x"}},"restart_policy":{{"Name":"unless-stopped","MaximumRetryCount":0}}}}"#,
            id('a')
        )
    }

    const EXITED: &str = r#"{"Status":"exited","Running":false,"Pid":0,"ExitCode":137,"Error":"","StartedAt":"2026-10-01T10:00:00Z","FinishedAt":"2026-10-01T11:00:00Z","OOMKilled":true}"#;

    /// A container that failed to start carries docker's `State.Error`; a
    /// long one is cut and the detail says so.
    #[test]
    fn detail_carries_the_state_error_of_a_failed_start() {
        let failed = r#"{"Status":"exited","ExitCode":255,"Error":"cannot access path /var/lib/docker/zfs/graph/x/bin: no such file or directory","StartedAt":"t","FinishedAt":"t","OOMKilled":false}"#;
        let d = container_detail(detail_row(failed, "null", "null", "{}").as_bytes()).unwrap();
        assert_eq!(
            d.state.error,
            "cannot access path /var/lib/docker/zfs/graph/x/bin: no such file or directory"
        );
        assert!(!d.truncated);
        let long = format!(
            r#"{{"Status":"exited","ExitCode":255,"Error":"{}","StartedAt":"t","FinishedAt":"t"}}"#,
            "e".repeat(DETAIL_VALUE_MAX + 10)
        );
        let d = container_detail(detail_row(&long, "null", "null", "{}").as_bytes()).unwrap();
        assert_eq!(d.state.error.len(), DETAIL_VALUE_MAX);
        assert!(d.truncated);
        // An empty error is left out of the serialized detail.
        let d = container_detail(detail_row(EXITED, "null", "null", "{}").as_bytes()).unwrap();
        assert!(
            serde_json::to_value(&d.state)
                .unwrap()
                .get("error")
                .is_none()
        );
    }

    #[test]
    fn detail_without_a_healthcheck_env_or_networks() {
        let d = container_detail(detail_row(EXITED, "null", "null", "{}").as_bytes()).unwrap();
        assert_eq!(d.id, id('a'));
        assert_eq!(d.name, "web-1");
        assert_eq!(d.image_ref, "nginx:1");
        assert_eq!(
            d.state,
            DetailState {
                status: "exited".into(),
                exit_code: 137,
                restart_count: 3,
                started_at: "2026-10-01T10:00:00Z".into(),
                finished_at: "2026-10-01T11:00:00Z".into(),
                oom_killed: true,
                error: String::new(),
            }
        );
        assert!(d.health.is_none());
        assert!(d.env.is_empty() && d.mounts.is_empty() && d.networks.is_empty());
        assert_eq!(d.restart_policy, "unless-stopped");
        assert_eq!(d.labels.len(), 1, "only compose labels: {:?}", d.labels);
        assert!(!d.truncated);
        // The template never names a field docker may leave out.
        assert!(!DETAIL_FORMAT.contains(".State.Health"));
    }

    #[test]
    fn detail_health_env_mounts_and_networks() {
        let probes: Vec<String> = (0..7)
            .map(|i| {
                format!(r#"{{"Start":"s{i}","End":"e{i}","ExitCode":{i},"Output":"out {i} \n"}}"#)
            })
            .collect();
        let state = format!(
            r#"{{"Status":"running","ExitCode":0,"StartedAt":"t","FinishedAt":"0001-01-01T00:00:00Z","OOMKilled":false,"Health":{{"Status":"unhealthy","FailingStreak":4,"Log":[{}]}}}}"#,
            probes.join(",")
        );
        let d = container_detail(
            detail_row(
                &state,
                r#"["DB_PASSWORD=s3cret","URL=a=b","BARE"," SPACE =x "]"#,
                r#"[{"Type":"bind","Source":"/srv/web","Destination":"/data","RW":false},{"Type":"volume","Name":"v","Source":"/var/lib/docker/volumes/v/_data","Destination":"/v"}]"#,
                r#"{"front":{"IPAddress":"172.18.0.2","Aliases":["web","web-1"],"GwPriority":-1},"back":{"IPAddress":"","Aliases":null}}"#,
            )
            .as_bytes(),
        )
        .unwrap();
        let h = d.health.expect("health");
        assert_eq!((h.status.as_str(), h.failing_streak), ("unhealthy", 4));
        let starts: Vec<&str> = h.log.iter().map(|p| p.start.as_str()).collect();
        assert_eq!(starts, ["s2", "s3", "s4", "s5", "s6"], "the newest five");
        assert_eq!(h.log[4].output, "out 6 \n", "never trimmed");
        let env: Vec<(&str, &str)> = d
            .env
            .iter()
            .map(|e| (e.name.as_str(), e.value.as_str()))
            .collect();
        assert_eq!(
            env,
            [
                ("DB_PASSWORD", "s3cret"),
                ("URL", "a=b"),
                ("BARE", ""),
                (" SPACE ", "x ")
            ]
        );
        assert_eq!(d.mounts.len(), 2);
        assert_eq!((d.mounts[0].kind.as_str(), d.mounts[0].rw), ("bind", false));
        assert!(d.mounts[1].rw, "an unreported RW counts as writable");
        assert_eq!(d.mounts[1].destination, "/v");
        let nets: Vec<(&str, &str, usize)> = d
            .networks
            .iter()
            .map(|n| (n.name.as_str(), n.ip.as_str(), n.aliases.len()))
            .collect();
        assert_eq!(nets, [("back", "", 0), ("front", "172.18.0.2", 2)]);
        let prio: Vec<Option<i64>> = d.networks.iter().map(|n| n.gw_priority).collect();
        assert_eq!(prio, [None, Some(-1)], "an older engine reports none");
        assert!(!d.truncated);
    }

    #[test]
    fn detail_bounds_lists_and_values() {
        let many: Vec<String> = (0..DETAIL_LIST_MAX + 3)
            .map(|i| format!("\"K{i}=v\""))
            .collect();
        let long = format!("\"BIG={}é\"", "x".repeat(DETAIL_VALUE_MAX - 1));
        let env = format!("[{long},{}]", many.join(","));
        let d = container_detail(detail_row(EXITED, &env, "[]", "{}").as_bytes()).unwrap();
        assert_eq!(d.env.len(), DETAIL_LIST_MAX);
        assert!(d.truncated);
        let big = &d.env[0];
        assert!(big.truncated);
        assert_eq!(
            big.value.len(),
            DETAIL_VALUE_MAX - 1,
            "cut at a char boundary"
        );
        assert!(!d.env[1].truncated);

        let src = "/".to_string() + &"s".repeat(DETAIL_VALUE_MAX + 10);
        let mounts = format!(r#"[{{"Type":"bind","Source":"{src}","Destination":"/d"}}]"#);
        let d = container_detail(detail_row(EXITED, "[]", &mounts, "{}").as_bytes()).unwrap();
        assert_eq!(d.mounts[0].source.len(), DETAIL_VALUE_MAX);
        assert!(d.truncated);
    }

    #[test]
    fn detail_refuses_other_than_one_row() {
        let one = detail_row(EXITED, "[]", "[]", "{}");
        assert!(container_detail(format!("{one}\n{one}\n").as_bytes()).is_err());
        assert!(container_detail(b"").is_err());
        assert!(container_detail(b"{}").is_err());
    }

    #[test]
    fn pid_rows() {
        let out = format!(
            "{{\"pid\":10,\"id\":\"{}\",\"name\":\"/a\"}}\n{{\"pid\":0,\"id\":\"{}\",\"name\":\"/b\"}}\n",
            id('a'),
            id('b')
        );
        let p = pids(out.as_bytes()).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].0, 10);
        assert_eq!(p[0].1.name, "a");
    }

    #[test]
    fn image_layers_rows() {
        let up = "/var/lib/docker/overlay2/aaa/diff";
        let got = image_layers(format!(r#"{{"graph_driver":{{"Name":"overlay2","Data":{{"UpperDir":"{up}","LowerDir":"/var/lib/docker/overlay2/bbb/diff:/var/lib/docker/overlay2/ccc/diff","MergedDir":"/m","WorkDir":"/w"}}}}}}"#).as_bytes());
        assert_eq!(
            got,
            Some(vec![
                up.to_string(),
                "/var/lib/docker/overlay2/bbb/diff".into(),
                "/var/lib/docker/overlay2/ccc/diff".into()
            ])
        );
        // One layer: no LowerDir.
        assert_eq!(
            image_layers(
                format!(r#"{{"graph_driver":{{"Name":"overlay2","Data":{{"UpperDir":"{up}"}}}}}}"#)
                    .as_bytes()
            ),
            Some(vec![up.to_string()])
        );
        // The containerd store (another driver, or no GraphDriver at all,
        // which `index` renders as null), an odd path: not known.
        assert_eq!(
            image_layers(br#"{"graph_driver":{"Name":"","Data":null}}"#),
            None
        );
        assert_eq!(image_layers(br#"{"graph_driver":null}"#), None);
        assert_eq!(
            image_layers(br#"{"graph_driver":{"Name":"overlay2","Data":{"UpperDir":"/var/lib/docker/overlay2/../x/diff"}}}"#),
            None
        );
        assert_eq!(
            image_layers(br#"{"graph_driver":{"Name":"overlay2","Data":{"UpperDir":"rel/diff"}}}"#),
            None
        );
    }

    /// docker runs an image template against the raw inspect JSON with
    /// `missingkey=error` (see [`IMAGE_FORMAT`]): a key the engine may omit
    /// is read only with `index`, which yields `null` for it, never with a
    /// field path, which fails the whole command.
    #[test]
    fn image_templates_index_what_may_be_absent() {
        assert!(IMAGE_FORMAT.contains(r#""variant":{{json (index . "Variant")}}"#));
        assert!(IMAGE_FORMAT.contains(r#""healthcheck":{{json (index .Config "Healthcheck")}}"#));
        assert_eq!(
            IMAGE_LAYERS_FORMAT,
            r#"{"graph_driver":{{json (index . "GraphDriver")}}}"#
        );
        for t in [IMAGE_FORMAT, IMAGE_LAYERS_FORMAT] {
            for path in [".Variant", ".Healthcheck", ".GraphDriver"] {
                assert!(!t.contains(path), "{path} in {t}");
            }
        }
    }

    #[test]
    fn image_rows() {
        let i = image_inspect(
            br#"{"id":"sha256:ab","repo_digests":["nginx@sha256:cd"],"os":"linux","arch":"arm64","variant":"v8"}"#,
        )
        .unwrap();
        assert_eq!(i.variant.as_deref(), Some("v8"));
        let i = image_inspect(
            br#"{"id":"sha256:ab","repo_digests":null,"os":"linux","arch":"amd64","variant":""}"#,
        )
        .unwrap();
        assert!(i.repo_digests.is_empty());
        assert_eq!(i.variant, None);
        // What IMAGE_FORMAT renders for an image without a variant, verbatim
        // (a real docker, lscr.io/linuxserver/sonarr, linux/amd64).
        let i = image_inspect(
            br#"{"id":"sha256:eadaf56275e3aaff19428815f22ab68a9cae4e11e7eb368c96087aae7501529a","repo_digests":["lscr.io/linuxserver/sonarr@sha256:82172b363f9eddc02aca544f880a044f2ceb9aaf190bc87e4454e2f705eb91d0"],"os":"linux","arch":"amd64","variant":null}
"#,
        )
        .unwrap();
        assert_eq!(i.arch, "amd64");
        assert_eq!(i.repo_digests.len(), 1);
        assert_eq!(i.variant, None);
        assert_eq!(i.healthcheck, None, "no Config.Healthcheck in the row");
        let i = image_inspect(
            br#"{"id":"sha256:ab","repo_digests":null,"os":"linux","arch":"amd64","variant":null,"healthcheck":{"Test":["CMD-SHELL","curl -f http://localhost/ || exit 1"],"Interval":30000000000,"Retries":3}}"#,
        )
        .unwrap();
        let h = i.healthcheck.expect("healthcheck");
        assert_eq!(h.test[0], "CMD-SHELL");
        assert_eq!((h.interval, h.timeout, h.retries), (30_000_000_000, 0, 3));
        let i = image_inspect(
            br#"{"id":"sha256:ab","repo_digests":null,"os":"linux","arch":"amd64","variant":null,"healthcheck":null}"#,
        )
        .unwrap();
        assert_eq!(i.healthcheck, None);

        let ls = image_ls(br#"{"Containers":"N/A","CreatedAt":"2024-01-01 00:00:00 +0000 UTC","CreatedSince":"x","Digest":"sha256:cd","ID":"sha256:ab","Repository":"nginx","SharedSize":"N/A","Size":"187MB","Tag":"1","UniqueSize":"N/A","VirtualSize":"187MB"}
"#).unwrap();
        assert_eq!(ls[0].repository, "nginx");
        assert_eq!(ls[0].digest, "sha256:cd");
    }

    #[test]
    fn df_rows() {
        let out = concat!(
            r#"{"Active":"2","Reclaimable":"1GB (50%)","Size":"2GB","TotalCount":"5","Type":"Images"}"#,
            "\n",
            r#"{"Active":"2","Reclaimable":"0B (0%)","Size":"1kB","TotalCount":"2","Type":"Containers"}"#,
            "\n",
            r#"{"Active":"1","Reclaimable":"0B","Size":"3GB","TotalCount":"4","Type":"Local Volumes"}"#,
            "\n",
            r#"{"Active":"0","Reclaimable":"0B","Size":"0B","TotalCount":"0","Type":"Build Cache"}"#,
            "\n"
        );
        let d = df(out.as_bytes()).unwrap();
        assert_eq!(d.images.total, "5");
        assert_eq!(d.volumes.size, "3GB");
        assert!(
            df(br#"{"Active":"0","Reclaimable":"0B","Size":"0B","TotalCount":"0","Type":"Other"}"#)
                .is_err()
        );
    }

    #[test]
    fn prune_text() {
        let p = image_prune(
            b"Deleted Images:\nuntagged: nginx:1\ndeleted: sha256:ab\ndeleted: sha256:cd\n\nTotal reclaimed space: 1.2GB\n",
        )
        .unwrap();
        assert_eq!(p.untagged, ["nginx:1"]);
        assert_eq!(p.deleted, ["sha256:ab", "sha256:cd"]);
        assert_eq!(p.space_reclaimed, "1.2GB");
        let none = image_prune(b"Total reclaimed space: 0B\n").unwrap();
        assert!(none.deleted.is_empty());
    }

    #[test]
    fn volumes() {
        let v = volume_names(b"\"web_data\"\n\"other\"\n").unwrap();
        assert_eq!(v.len(), 2);
        assert!(volume_names(b"\"-bad\"\n").is_err());
        let i = volume_inspect(
            br#"{"name":"web_data","driver":"local","options":{"device":"/srv/data","o":"bind","type":"none"},"labels":{"com.docker.compose.project":"web"}}
{"name":"other","driver":"local","options":null,"labels":null}
"#,
        )
        .unwrap();
        assert_eq!(i[0].options.as_ref().unwrap()["device"], "/srv/data");
        assert_eq!(i[0].compose_project(), Some("web"));
        let n = network_inspect(
            concat!(
                r#"{"name":"web_default","driver":"bridge","options":{},"labels":{"com.docker.compose.project":"web"}}"#,
                "\n",
                r#"{"name":"lan","driver":"macvlan","options":{"parent":"eth0"},"labels":null}"#,
                "\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(n[0].compose_project(), Some("web"));
        assert_eq!(
            (n[1].driver.as_str(), n[1].compose_project()),
            ("macvlan", None)
        );
        assert_eq!(
            network_names(b"\"web_default\"\n\"bridge\"\n").unwrap(),
            [
                NetworkName::parse("web_default").unwrap(),
                NetworkName::parse("bridge").unwrap()
            ]
        );
        assert!(network_names(b"\"-x\"\n").is_err());
        assert_eq!(i[1].options, None);
        assert_eq!(i[1].compose_project(), None);
    }

    #[test]
    fn compose_ps_both_shapes() {
        let ndjson =
            b"{\"Name\":\"web-1\",\"Service\":\"web\",\"State\":\"running\",\"Image\":\"nginx\"}\n";
        assert_eq!(compose_ps(ndjson).unwrap()[0].service, "web");
        let arr = b"[{\"Name\":\"web-1\",\"Service\":\"web\",\"State\":\"running\",\"Image\":\"nginx\"}]\n";
        assert_eq!(compose_ps(arr).unwrap()[0].name, "web-1");
        assert!(compose_ps(b"").unwrap().is_empty());
    }
}
