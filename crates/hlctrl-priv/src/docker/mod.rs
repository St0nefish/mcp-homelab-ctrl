//! The docker CLI, as the helper runs it (§10, §11.9).
//!
//! - [`args`] — the typed argv values (`ContainerId`, the label filter, …).
//! - [`parse`] — pure parsers over docker's output, each fed by a fixed
//!   Go template that renders one JSON object per row.
//! - [`tar`] — the one-entry ustar archive `docker.copy_in` writes and reads.
//! - The runners below: every one builds its argv from static fragments and
//!   typed values, runs it through `exec` with the cleared environment
//!   (`DOCKER_CONFIG=/root/.docker`, so registry credentials are root's own
//!   `config.json`, §10.7), and parses the captured stdout.
//!
//! A container a caller names is always resolved through
//! [`resolve_container`] (`docker ps -a --no-trunc`), and only the full id
//! found there is sent to docker (§10.1).
//!
//! [`pid_map`] is the internal API `proc.mount_holders` uses to attribute a
//! pid to a container.

pub mod args;
pub mod parse;
pub mod tar;

use std::collections::{BTreeSet, HashMap};

use crate::exec::{
    CaptureLimits, Captured, Cmd, EnvExtra, ExecError, Program, Programs, ResolvedProgram,
};
use crate::proto::docker_ops::{
    ContainerDetail, ContainerInspect, ContainerRef, ImageInspect, ImageRef,
};
use crate::proto::error::{ErrorKind, HelperError};

use args::{ContainerId, LabelFilter, NetworkName, VolumeName};
pub use parse::{ContainerInfo, NetworkInfo, PsEntry, VolumeInfo};

/// The resolved docker CLI, or `unavailable` (feature `docker`).
///
/// # Errors
///
/// `unavailable` with `feature = "docker"` when no candidate passed (§6.5).
pub fn docker(programs: &Programs) -> Result<&ResolvedProgram, HelperError> {
    programs.get(Program::Docker).map_err(HelperError::from)
}

/// A docker command with the hint banner off.
pub fn cmd(program: &ResolvedProgram) -> Cmd<'_> {
    Cmd::new(program).env(EnvExtra::DockerCliHintsOff)
}

/// Run a capture, mapping a spawn or limit failure to the wire error.
///
/// # Errors
///
/// As [`Cmd::capture`], converted.
pub fn capture(cmd: &Cmd<'_>) -> Result<Captured, HelperError> {
    cmd.capture(&CaptureLimits::default())
        .map_err(HelperError::from)
}

/// Run a capture that must succeed.
///
/// # Errors
///
/// As [`capture`], plus `command_failed` for a non-zero exit.
pub fn capture_ok(cmd: &Cmd<'_>) -> Result<Captured, HelperError> {
    capture(cmd)?.success().map_err(HelperError::from)
}

/// docker printed something its parser refuses: a helper/daemon mismatch,
/// reported as `internal` with the parser's position.
pub fn bad_output(e: &parse::ParseError) -> HelperError {
    HelperError::internal(e.to_string())
        .with("reason", "unparsable_output")
        .with("program", "docker")
}

/// Whether a failed capture's stderr says the object does not exist.
pub fn says_not_found(c: &Captured) -> bool {
    let t = &c.stderr().text;
    t.contains("No such container") || t.contains("No such object") || t.contains("No such image")
}

/// Whether a failed `docker cp` *read* says nothing is at the path inside the
/// container.
///
/// The wording is the client's and the daemon's, not this code's, and it has
/// changed between versions, so every one this is known to answer with counts:
///
/// - `Error response from daemon: Could not find the file <path> in container
///   <id>`, what a current client prints for `docker cp <id>:<missing> -`;
/// - `Error: No such container:path: <id>:<path>`, what older ones print.
///
/// Both wordings are docker's own refusal of a read of a path that is not
/// there. Anything else stays a failure: a daemon or storage error that
/// happens to mention some other path must not be read as "nothing is here",
/// because a probe that says absent lets the write replace whatever is really
/// at the path without `overwrite`.
///
/// [`says_not_found`] is deliberately not widened: its other callers ask about
/// a container, an object or an image, and a path-level wording must not
/// answer those. And an unexplained failure is never read as an absence:
/// `docker.copy_in` writes over what a probe could not read only when docker
/// itself said the path is missing.
pub fn says_path_absent(c: &Captured) -> bool {
    let t = &c.stderr().text;
    says_not_found(c)
        || (t.contains("Could not find the file") && t.contains(" in container"))
        || t.contains("No such container:path")
}

fn not_found(target: &str, what: &str) -> HelperError {
    HelperError::new(
        ErrorKind::NotFound,
        format!("{what} {target:?} does not exist"),
    )
    .with("target", target)
}

/// `docker ps [-a] [--filter label=…] --no-trunc --format PS_FORMAT`.
///
/// # Errors
///
/// `unavailable`, `command_failed`, or `internal` for unparsable output.
pub fn ps(
    programs: &Programs,
    filter: Option<&LabelFilter>,
    include_stopped: bool,
) -> Result<Vec<PsEntry>, HelperError> {
    let mut c = cmd(docker(programs)?).lit("ps");
    if include_stopped {
        c = c.lit("-a");
    }
    if let Some(f) = filter {
        c = c.opt("--filter", f).map_err(argv_err)?;
    }
    let c = c.lits(&["--no-trunc", "--format", parse::PS_FORMAT]);
    let out = capture_ok(&c)?;
    parse::ps(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

/// `docker ps -a --filter name=<name> --no-trunc --format PS_FORMAT`: every
/// container docker lists for that name. Docker matches the filter as a
/// substring, so the caller picks the exact name out of the rows.
///
/// # Errors
///
/// As [`ps`].
pub fn ps_named(
    programs: &Programs,
    name: &args::NameFilter<'_>,
) -> Result<Vec<PsEntry>, HelperError> {
    let c = cmd(docker(programs)?)
        .lits(&["ps", "-a"])
        .opt("--filter", name)
        .map_err(argv_err)?
        .lits(&["--no-trunc", "--format", parse::PS_FORMAT]);
    let out = capture_ok(&c)?;
    parse::ps(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

/// `docker ps -a --filter <filter> --no-trunc --format CONFIG_HASH_FORMAT`:
/// every container of a compose project with its recorded config hash.
///
/// # Errors
///
/// `unavailable`, `command_failed`, or `internal` for unparsable output.
pub fn container_hashes(
    programs: &Programs,
    filter: &LabelFilter,
) -> Result<Vec<parse::ContainerHash>, HelperError> {
    let c = cmd(docker(programs)?)
        .lits(&["ps", "-a"])
        .opt("--filter", filter)
        .map_err(argv_err)?
        .lits(&["--no-trunc", "--format", parse::CONFIG_HASH_FORMAT]);
    let out = capture_ok(&c)?;
    parse::container_hashes(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

/// Resolve a caller's container reference against `docker ps -a` (§10.1):
/// an exact name first, then a unique id prefix.
///
/// # Errors
///
/// `not_found`; `conflict` (reason `ambiguous`) when a prefix matches more
/// than one container, or a name and a prefix name different ones.
pub fn resolve_container(programs: &Programs, r: &ContainerRef) -> Result<PsEntry, HelperError> {
    let rows = ps(programs, None, true)?;
    resolve_in(rows, r)
}

/// [`resolve_container`] over a listing already taken.
///
/// # Errors
///
/// As [`resolve_container`].
pub fn resolve_in(rows: Vec<PsEntry>, r: &ContainerRef) -> Result<PsEntry, HelperError> {
    let by_name: Vec<&PsEntry> = rows
        .iter()
        .filter(|e| e.names.iter().any(|n| n == r.as_str()))
        .collect();
    let by_id: Vec<&PsEntry> = match r.as_id_prefix() {
        Some(p) => rows
            .iter()
            .filter(|e| e.id.as_str().starts_with(p))
            .collect(),
        None => Vec::new(),
    };
    let ambiguous = || {
        HelperError::new(
            ErrorKind::Conflict,
            format!("container {:?} matches more than one container", r.as_str()),
        )
        .with("reason", "ambiguous")
    };
    let mut found: BTreeSet<&ContainerId> = BTreeSet::new();
    found.extend(by_name.iter().map(|e| &e.id));
    if by_name.is_empty() {
        found.extend(by_id.iter().map(|e| &e.id));
    } else if by_id.iter().any(|e| !found.contains(&e.id)) {
        return Err(ambiguous());
    }
    match found.len() {
        0 => Err(not_found(r.as_str(), "container")),
        1 => {
            let id = found.into_iter().next().cloned();
            rows.into_iter()
                .find(|e| Some(&e.id) == id.as_ref())
                .ok_or_else(|| HelperError::internal("resolved container vanished"))
        }
        _ => Err(ambiguous()),
    }
}

/// `docker inspect --type container --format INSPECT_FORMAT -- <id>`.
///
/// # Errors
///
/// `not_found` when the container is gone; `command_failed`; `internal`.
pub fn inspect(programs: &Programs, id: &ContainerId) -> Result<ContainerInspect, HelperError> {
    let c = cmd(docker(programs)?)
        .lits(&[
            "inspect",
            "--type",
            "container",
            "--format",
            parse::INSPECT_FORMAT,
        ])
        .end_of_options()
        .arg(id)
        .map_err(argv_err)?;
    let out = capture(&c)?;
    if !out.status().success() && says_not_found(&out) {
        return Err(not_found(id.as_str(), "container"));
    }
    let out = out.success()?;
    let fs = crate::compose::hostfs::RealHostFs;
    parse::container_inspect_with(out.stdout_bytes(), &|s| exposes_docker_socket(s, &fs))
        .map_err(|e| bad_output(&e))
}

/// `docker inspect --type container --format BASELINE_FORMAT -- <id>`, for
/// seeding a baseline: `None` when the container is gone (removed since it
/// was listed).
///
/// # Errors
///
/// `command_failed`; `internal` for unparsable output.
pub fn inspect_baseline(
    programs: &Programs,
    id: &ContainerId,
) -> Result<Option<parse::ContainerBaseline>, HelperError> {
    let c = cmd(docker(programs)?)
        .lits(&[
            "inspect",
            "--type",
            "container",
            "--format",
            parse::BASELINE_FORMAT,
        ])
        .end_of_options()
        .arg(id)
        .map_err(argv_err)?;
    let out = capture(&c)?;
    if !out.status().success() && says_not_found(&out) {
        return Ok(None);
    }
    let out = out.success()?;
    let mut rows = parse::container_baselines(out.stdout_bytes()).map_err(|e| bad_output(&e))?;
    if rows.len() != 1 {
        return Err(bad_output(&parse::ParseError {
            what: "docker inspect",
            line: rows.len(),
            detail: "expected exactly one container".into(),
        }));
    }
    Ok(rows.pop())
}

/// `docker inspect --type container --format DETAIL_FORMAT -- <id>`
/// (`docker.container_detail`).
///
/// # Errors
///
/// `not_found` when the container is gone; `command_failed`; `internal`.
pub fn inspect_detail(
    programs: &Programs,
    id: &ContainerId,
) -> Result<ContainerDetail, HelperError> {
    let c = cmd(docker(programs)?)
        .lits(&[
            "inspect",
            "--type",
            "container",
            "--format",
            parse::DETAIL_FORMAT,
        ])
        .end_of_options()
        .arg(id)
        .map_err(argv_err)?;
    let out = capture(&c)?;
    if !out.status().success() && says_not_found(&out) {
        return Err(not_found(id.as_str(), "container"));
    }
    let out = out.success()?;
    parse::container_detail(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

/// Whether a mount source reaches a daemon socket on the host (§10.6): the
/// socket itself or a directory holding it, as written
/// ([`parse::covers_socket`]) or after following root-owned links
/// (`/srv/dockerrun → /run`). A source the walk cannot judge (an untrusted
/// symlink, an I/O error) is [`SocketReach::Unjudged`]: neither privileged
/// nor ruled out, reported as such.
pub fn exposes_docker_socket(
    source: &str,
    fs: &dyn crate::compose::hostfs::HostFs,
) -> parse::SocketReach {
    use crate::path::NormPath;
    use parse::SocketReach;
    if parse::covers_socket(source) {
        return SocketReach::Yes;
    }
    let Some(real) = NormPath::parse(source)
        .ok()
        .and_then(|p| fs.canonicalize(&p).ok())
        .map(|c| c.real)
    else {
        return SocketReach::Unjudged;
    };
    let reaches = parse::DOCKER_SOCKETS.iter().any(|s| {
        let Ok(sock) = NormPath::parse(s) else {
            return false;
        };
        let sock_real = fs.canonicalize(&sock).map_or(sock.clone(), |c| c.real);
        crate::policy::is_at_or_beneath(&sock, &real)
            || crate::policy::is_at_or_beneath(&sock_real, &real)
    });
    if reaches {
        SocketReach::Yes
    } else {
        SocketReach::No
    }
}

/// Every running container's main pid, mapped to its id and name: the
/// internal API `proc.mount_holders` (§11.8) attributes a pid with.
///
/// `docker ps --no-trunc` lists the running containers, then one
/// `docker inspect` reads their pids. A container that exits between the
/// two is simply absent (docker reports it on stderr and exits 1; the rows
/// it did print are kept).
///
/// # Errors
///
/// `unavailable` when docker is absent (the caller reports
/// `containers_known: false`); `command_failed`; `internal`.
pub fn pid_map(programs: &Programs) -> Result<HashMap<u32, ContainerInfo>, HelperError> {
    let rows = ps(programs, None, false)?;
    if rows.is_empty() {
        return Ok(HashMap::new());
    }
    let ids: Vec<&ContainerId> = rows.iter().map(|e| &e.id).collect();
    let c = cmd(docker(programs)?)
        .lits(&[
            "inspect",
            "--type",
            "container",
            "--format",
            parse::PID_FORMAT,
        ])
        .end_of_options()
        .args(ids)
        .map_err(argv_err)?;
    let out = capture(&c)?;
    if !out.status().success() && !says_not_found(&out) {
        return Err(out.success().map_err(HelperError::from).unwrap_err());
    }
    Ok(parse::pids(out.stdout_bytes())
        .map_err(|e| bad_output(&e))?
        .into_iter()
        .collect())
}

/// Every docker volume's name (`docker volume ls`).
///
/// # Errors
///
/// `unavailable`, `command_failed`, `internal`.
pub fn volume_names(programs: &Programs) -> Result<Vec<VolumeName>, HelperError> {
    let c = cmd(docker(programs)?).lits(&["volume", "ls", "--format", parse::VOLUME_LS_FORMAT]);
    let out = capture_ok(&c)?;
    parse::volume_names(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

/// `docker volume inspect` of volumes docker itself listed.
///
/// # Errors
///
/// `unavailable`, `command_failed`, `internal`.
pub fn volume_inspect(
    programs: &Programs,
    names: &[&VolumeName],
) -> Result<Vec<VolumeInfo>, HelperError> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let c = cmd(docker(programs)?)
        .lits(&[
            "volume",
            "inspect",
            "--format",
            parse::VOLUME_INSPECT_FORMAT,
        ])
        .end_of_options()
        .args(names.iter().copied())
        .map_err(argv_err)?;
    let out = capture_ok(&c)?;
    parse::volume_inspect(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

/// Every container (running or not) with the mounts docker lists for it:
/// the helper's own scan of who references a volume.
///
/// # Errors
///
/// `unavailable`, `command_failed`, `internal`.
pub fn volume_users(programs: &Programs) -> Result<Vec<parse::VolumeUserLine>, HelperError> {
    let c = cmd(docker(programs)?).lits(&[
        "ps",
        "-a",
        "--no-trunc",
        "--format",
        parse::VOLUME_USERS_FORMAT,
    ]);
    let out = capture_ok(&c)?;
    parse::volume_users(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

/// Volume sizes as `docker system df -v` reports them; empty when docker
/// does not answer in a shape this parses.
pub fn volume_sizes(programs: &Programs) -> std::collections::BTreeMap<String, String> {
    let Ok(program) = docker(programs) else {
        return Default::default();
    };
    let c = cmd(program).lits(&["system", "df", "-v", "--format", "json"]);
    match capture(&c) {
        Ok(out) if out.status().success() => parse::volume_sizes(out.stdout_bytes()),
        _ => Default::default(),
    }
}

/// `docker volume rm -- <name>`, of a name `docker volume ls` printed. The
/// captured run is returned whatever its exit, for the op to classify.
///
/// # Errors
///
/// `unavailable`, or a spawn or limit failure.
pub fn volume_rm(programs: &Programs, name: &VolumeName) -> Result<Captured, HelperError> {
    let c = cmd(docker(programs)?)
        .lits(&["volume", "rm"])
        .end_of_options()
        .arg(name)
        .map_err(argv_err)?;
    capture(&c)
}

/// Every docker network's name (`docker network ls`).
///
/// # Errors
///
/// `unavailable`, `command_failed`, `internal`.
pub fn network_names(programs: &Programs) -> Result<Vec<NetworkName>, HelperError> {
    let c = cmd(docker(programs)?).lits(&["network", "ls", "--format", parse::NETWORK_LS_FORMAT]);
    let out = capture_ok(&c)?;
    parse::network_names(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

/// `docker network inspect` of networks docker itself listed.
///
/// # Errors
///
/// `unavailable`, `command_failed`, `internal`.
pub fn network_inspect(
    programs: &Programs,
    names: &[&NetworkName],
) -> Result<Vec<NetworkInfo>, HelperError> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let c = cmd(docker(programs)?)
        .lits(&[
            "network",
            "inspect",
            "--format",
            parse::NETWORK_INSPECT_FORMAT,
        ])
        .end_of_options()
        .args(names.iter().copied())
        .map_err(argv_err)?;
    let out = capture_ok(&c)?;
    parse::network_inspect(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

/// `docker network inspect --format NETWORKS_FORMAT` of networks docker
/// itself listed, each with at most `members_max` members.
///
/// # Errors
///
/// `unavailable`, `command_failed`, `internal`.
pub fn networks(
    programs: &Programs,
    names: &[&NetworkName],
    members_max: usize,
) -> Result<Vec<crate::proto::docker_ops::NetworkRow>, HelperError> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let c = cmd(docker(programs)?)
        .lits(&["network", "inspect", "--format", parse::NETWORKS_FORMAT])
        .end_of_options()
        .args(names.iter().copied())
        .map_err(argv_err)?;
    let out = capture_ok(&c)?;
    parse::networks(out.stdout_bytes(), members_max).map_err(|e| bad_output(&e))
}

/// The names of the volumes labelled with compose project `project`
/// (`docker volume ls --filter label=com.docker.compose.project=<p>`).
///
/// # Errors
///
/// `unavailable`, `command_failed`, `internal`.
pub fn project_volume_names(
    programs: &Programs,
    project: &crate::proto::types::ProjectName,
) -> Result<Vec<VolumeName>, HelperError> {
    let c = cmd(docker(programs)?)
        .lits(&["volume", "ls"])
        .opt("--filter", &LabelFilter::Project(project.clone()))
        .map_err(argv_err)?
        .lits(&["--format", parse::VOLUME_LS_FORMAT]);
    let out = capture_ok(&c)?;
    parse::volume_names(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

/// `docker ps [-a] [--filter label=…] --no-trunc --format LABELS_FORMAT`:
/// each container with the well-known labels it carries.
///
/// # Errors
///
/// `unavailable`, `command_failed`, `internal`.
pub fn container_labels(
    programs: &Programs,
    filter: Option<&LabelFilter>,
    include_stopped: bool,
) -> Result<Vec<parse::LabelsEntry>, HelperError> {
    let mut c = cmd(docker(programs)?).lit("ps");
    if include_stopped {
        c = c.lit("-a");
    }
    if let Some(f) = filter {
        c = c.opt("--filter", f).map_err(argv_err)?;
    }
    let c = c.lits(&["--no-trunc", "--format", parse::LABELS_FORMAT]);
    let out = capture_ok(&c)?;
    parse::container_labels(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

/// `docker network rm -- <id>`, of an id `docker network inspect` printed.
/// The captured run is returned whatever its exit, for the op to classify.
///
/// # Errors
///
/// `unavailable`, or a spawn or limit failure.
pub fn network_rm(programs: &Programs, id: &args::NetworkId) -> Result<Captured, HelperError> {
    let c = cmd(docker(programs)?)
        .lits(&["network", "rm"])
        .end_of_options()
        .arg(id)
        .map_err(argv_err)?;
    capture(&c)
}

/// `docker network inspect` of networks docker itself listed, with what
/// decides whether compose would recreate each ([`parse::network_detail`]).
///
/// # Errors
///
/// `unavailable`, `command_failed`, `internal`.
pub fn network_detail(
    programs: &Programs,
    names: &[&NetworkName],
) -> Result<Vec<(String, crate::proto::docker_ops::LiveNetwork)>, HelperError> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let c = cmd(docker(programs)?)
        .lits(&[
            "network",
            "inspect",
            "--format",
            parse::NETWORK_DETAIL_FORMAT,
        ])
        .end_of_options()
        .args(names.iter().copied())
        .map_err(argv_err)?;
    let out = capture_ok(&c)?;
    parse::network_detail(out.stdout_bytes()).map_err(|e| bad_output(&e))
}

/// `docker image inspect` of one image: `None` when the node has no image
/// of that name.
///
/// # Errors
///
/// `unavailable`, `command_failed`, `internal`.
pub fn image_inspect(
    programs: &Programs,
    image: &ImageRef,
) -> Result<Option<ImageInspect>, HelperError> {
    let c = cmd(docker(programs)?)
        .lits(&["image", "inspect", "--format", parse::IMAGE_FORMAT])
        .end_of_options()
        .arg(image)
        .map_err(argv_err)?;
    let out = capture(&c)?;
    if !out.status().success() && says_not_found(&out) {
        return Ok(None);
    }
    let out = out.success()?;
    parse::image_inspect(out.stdout_bytes())
        .map(Some)
        .map_err(|e| bad_output(&e))
}

/// What docker has under the tag `image`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltImage {
    pub id: String,
    /// The compose project that built it, which compose labels it with.
    pub project: Option<String>,
}

/// `None` for an image docker does not have.
///
/// # Errors
///
/// As [`image_inspect`].
pub fn built_image(
    programs: &Programs,
    image: &ImageRef,
) -> Result<Option<BuiltImage>, HelperError> {
    let c = cmd(docker(programs)?)
        .lits(&["image", "inspect", "--format"])
        // `.ID`, the field: with the JSON's `.Id` docker falls back to the
        // JSON, where an image without labels is an error.
        .lit(r#"{{.ID}} {{index .Config.Labels "com.docker.compose.project"}}"#)
        .end_of_options()
        .arg(image)
        .map_err(argv_err)?;
    let out = capture(&c)?;
    if !out.status().success() && says_not_found(&out) {
        return Ok(None);
    }
    let out = out.success()?;
    let text = String::from_utf8_lossy(out.stdout_bytes());
    let line = crate::line::strip_line_ending(&text);
    let (id, project) = line.split_once(' ').unwrap_or((line, ""));
    Ok(Some(BuiltImage {
        id: id.to_string(),
        project: Some(project.to_string()).filter(|p| !p.is_empty()),
    }))
}

/// The overlay2 layer directories of `image`, top-most first; `None` when
/// docker stores it another way, has no such image, or the read fails
/// ([`parse::image_layers`]).
pub fn image_layers(programs: &Programs, image: &ImageRef) -> Option<Vec<String>> {
    let c = cmd(docker(programs).ok()?)
        .lits(&["image", "inspect", "--format", parse::IMAGE_LAYERS_FORMAT])
        .end_of_options()
        .arg(image)
        .ok()?;
    let out = capture(&c).ok()?;
    if !out.status().success() {
        return None;
    }
    parse::image_layers(out.stdout_bytes())
}

/// A value the argv builder refused, as the wire error (`schema`).
pub fn argv_err(e: crate::exec::ArgvError) -> HelperError {
    HelperError::from(ExecError::Argv(e))
}

/// The docker-backed [`ContainerLookup`] `proc.mount_holders` names a
/// namespace's container with: [`pid_map`]. Docker being absent is "not
/// known" (`containers_known: false`), never an error.
///
/// [`ContainerLookup`]: crate::zfs::holders::ContainerLookup
pub struct DockerContainers {
    programs: std::sync::Arc<Programs>,
}

impl DockerContainers {
    pub fn new(programs: std::sync::Arc<Programs>) -> Self {
        Self { programs }
    }
}

impl crate::zfs::holders::ContainerLookup for DockerContainers {
    fn containers(&self) -> Result<Option<Vec<crate::zfs::holders::ContainerInit>>, HelperError> {
        match pid_map(&self.programs) {
            Ok(map) => {
                let mut v: Vec<_> = map
                    .into_iter()
                    .map(|(pid, c)| crate::zfs::holders::ContainerInit {
                        id: c.id,
                        name: c.name,
                        pid,
                    })
                    .collect();
                v.sort_by_key(|c| c.pid);
                Ok(Some(v))
            }
            Err(e) if e.kind == ErrorKind::Unavailable => Ok(None),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compose::hostfs::{Canonical, HostFs, HostFsError, Scan};
    use crate::path::NormPath;

    /// `/srv/dockerrun` is a root-owned link to `/run`; `/srv/untrusted`
    /// a link a user could have made.
    struct Links;

    impl HostFs for Links {
        fn canonicalize(&self, path: &NormPath) -> Result<Canonical, HostFsError> {
            let s = path.to_string();
            let real = match s.as_str() {
                "/srv/dockerrun" => "/run".to_string(),
                "/var/run/docker.sock" => "/run/docker.sock".to_string(),
                "/srv/untrusted" => return Err(HostFsError::Symlink { at: s }),
                _ => s.clone(),
            };
            Ok(Canonical {
                via_symlink: real != s,
                real: NormPath::parse(&real).unwrap(),
                exists: true,
                kind: None,
            })
        }
        fn has_secrets_dir(&self, _: &NormPath) -> Result<bool, HostFsError> {
            Ok(false)
        }
        fn scan_secrets_dirs(&self, _: &NormPath, _: &[NormPath]) -> Result<Scan, HostFsError> {
            Ok(Scan::Clean)
        }
    }

    #[test]
    fn a_directory_holding_the_socket_is_privileged() {
        use parse::SocketReach;
        for yes in [
            "/var/run",
            "/run",
            "/",
            "/var",
            "/run/docker.sock",
            "/srv/dockerrun",
        ] {
            assert_eq!(
                exposes_docker_socket(yes, &Links),
                SocketReach::Yes,
                "{yes}"
            );
        }
        for no in [
            "/srv/data",
            "/run/user/1000",
            "/var/lib/docker/volumes/x/_data",
        ] {
            assert_eq!(exposes_docker_socket(no, &Links), SocketReach::No, "{no}");
        }
        // A user-owned link in an ordinary source: unjudged, not privileged.
        assert_eq!(
            exposes_docker_socket("/srv/untrusted", &Links),
            SocketReach::Unjudged
        );
    }
}
