//! Mount-namespace holder scan: which processes and containers keep a dataset
//! busy from outside the host's view.
//!
//! Ported from `hl dataset-destroy` (homelab-admin `bin/hl-dataset.sh`). The
//! failure it exists for: a dataset bind-mounted into a container lives in the
//! container's private mount namespace, invisible to the host's
//! `findmnt`/`lsof`, and `zfs destroy` reports "dataset is busy" — after it has
//! already destroyed some snapshots.
//!
//! # What is read
//!
//! 1. `grep -l -s -F -e <dataset> -- /proc/[0-9]*/mountinfo` (unprivileged:
//!    mountinfo is world-readable) — a coarse, substring candidate list of
//!    pids whose mount namespace mentions the dataset. The needle is the name
//!    as mountinfo writes it ([`encode_octal_escapes`]: a space is `\040`), not
//!    as ZFS prints it. The same command ends with `test -r /proc/1/mountinfo`:
//!    on a node whose `/proc` hides other users' processes (`hidepid`) the glob
//!    would silently cover only the SSH user's own, and "no holders" would mean
//!    "could not look", so the scan fails there instead.
//! 2. `docker ps -q --no-trunc` and `docker inspect` — the running containers'
//!    init pids, so a namespace can be named by its container.
//! 3. `sudo stat -L --printf '%n\t%i\n' -- /proc/self/ns/mnt /proc/<pid>/ns/mnt…`
//!    ([`crate::privileges::STAT`]) — each pid's mount-namespace id; `stat -L`
//!    follows the magic link and the nsfs inode number *is* the namespace id.
//!    Reading another user's `ns/` link needs ptrace access, hence `sudo`. The
//!    paths are listed explicitly, never globbed: the remote shell expands a
//!    glob as the unprivileged user.
//! 4. `tail -v -n +1 -- /proc/<rep>/mountinfo…` — one representative's
//!    mountinfo per namespace, parsed by field
//!    ([`crate::fs::mountinfo`]), which turns the substring candidates into
//!    real ZFS mounts of the dataset (or a descendant, or a snapshot of
//!    either). A process can exit between steps 3 and 4 and then yields no
//!    table: the namespace's next process is tried (up to [`TABLE_ROUNDS`]
//!    rounds), and a namespace that cannot be read at all is an error — never
//!    read as "no mount", which would drop a holder.
//! 5. `sudo stat -L --printf '%n\t%d\n' -- /proc/<pid>/{cwd,root,exe}…` — a
//!    process whose working directory, root or executable is on one of the
//!    dataset's devices holds a real reference.
//!
//! Mounts of datasets the path guard hides from the caller are left out of
//! everything this reports, so a hidden name never leaves through a mount
//! point ([`crate::fs::guard::PathGuard::shows_dataset_name`]).
//!
//! # Classification
//!
//! Per mount namespace that carries a mount of the dataset:
//!
//! - [`HolderClass::Container`] — the namespace is a running container's.
//! - [`HolderClass::OpenProc`] — not a container, and a process in it holds
//!   a reference (step 5). Always blocks.
//! - [`HolderClass::NsOnly`] — not a container and no reference found.
//!
//! Whether a holder blocks the destroy ([`MountHolder::blocks_destroy`]) does
//! not depend on its class. It turns on whether its mount looks *independent*
//! or a process in the namespace holds a reference. A mount without a
//! `master:N` tag (Docker's default `rprivate` bind) keeps the superblock alive
//! after the host unmount, so `zfs destroy` fails busy. A tagged mount is
//! *assumed* to follow the host's: that is a hint, not a guarantee — the kernel
//! removes a copy by its parent's propagation, not by its own tag, so a slave
//! bind of the dataset itself survives the host's unmount
//! ([`crate::fs::mountinfo::MountEntry::follows_a_master`]). The destroy flow
//! therefore runs this scan a second time after its unmount step and refuses to
//! go on while any namespace still mounts the hierarchy. The host's own
//! namespace is the one `zfs unmount` acts on, so it is reported only when a
//! process in it holds a reference.
//!
//! # Limits
//!
//! Open **file descriptors** and memory maps are not inspected: listing
//! `/proc/<pid>/fd` needs a root-side directory walk that no declared
//! elevated pattern provides. A host process holding an open file makes
//! `zfs unmount` fail, and a propagated mount with an open file makes the
//! host's unmount fail too (the kernel refuses an unmount whose propagated
//! copy is busy); the destroy flow unmounts as its own step and aborts before
//! `zfs destroy -r` on that failure, so a missed holder of that kind costs an
//! aborted run, never a lost snapshot.
//!
//! A mount namespace with **no process** in it is not scanned: namespaces are
//! found through `/proc/<pid>`, and one kept alive only by an nsfs bind mount
//! (`unshare --mount=<file>`, snapd's `/run/snapd/ns/*.mnt`) has no pid to
//! find it by. If such a namespace holds its own copy of a dataset's mount,
//! the host's unmount succeeds, the re-scan finds nothing, and `zfs destroy -r`
//! fails busy after it has destroyed snapshots.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::error::SshError;
use crate::frag;
use crate::fs::error::FsError;
use crate::fs::mountinfo::{DevId, MountEntry, encode_octal_escapes, parse_mountinfo_line};
use crate::fs::zfs::ZfsManager;
use crate::privileges::STAT;
use crate::remote_cmd::{Frag, RemoteCmd};

/// How many pids one batched command names, to stay well clear of `ARG_MAX`.
const BATCH: usize = 128;

/// How many rounds step 4 may take to read one mount table per namespace
/// before it gives up on a namespace whose processes keep exiting.
pub const TABLE_ROUNDS: usize = 3;

/// What kind of holder a namespace is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HolderClass {
    Container,
    OpenProc,
    NsOnly,
}

impl std::fmt::Display for HolderClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            HolderClass::Container => "container",
            HolderClass::OpenProc => "process",
            HolderClass::NsOnly => "mount-namespace",
        })
    }
}

/// The container a namespace belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContainerRef {
    /// Without Docker's leading `/`.
    pub name: String,
    pub id: String,
}

/// One mount namespace holding a mount of (or a reference into) the dataset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MountHolder {
    pub class: HolderClass,
    /// The pid holding a reference when there is one, otherwise the
    /// namespace's lowest pid.
    pub pid: u32,
    pub mnt_ns: u64,
    /// The namespace `zfs unmount` acts on.
    pub host_namespace: bool,
    pub container: Option<ContainerRef>,
    /// The namespace has a mount of the dataset that does not look like a copy
    /// the host's unmount will remove (it has no `master:N` tag).
    pub independent_mount: bool,
    /// A process in the namespace has its cwd, root or executable on the
    /// dataset.
    pub open_reference: bool,
    /// The dataset's mount points as this namespace sees them.
    pub mount_points: Vec<String>,
}

impl MountHolder {
    /// Does this holder make `zfs destroy -r` fail (see the module docs)?
    /// Whether the namespace is a container's decides nothing: it is a label.
    pub fn blocks_destroy(&self) -> bool {
        self.independent_mount || self.open_reference
    }
}

/// The scan result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct HolderScan {
    pub holders: Vec<MountHolder>,
    /// `false` when Docker could not be queried, so no namespace could be
    /// attributed to a container (each is then classified as if it were not
    /// one).
    pub containers_known: bool,
}

// ---------------------------------------------------------------------------
// Pure parsing and classification
// ---------------------------------------------------------------------------

/// Parse `grep -l` output: one `/proc/<pid>/mountinfo` per row.
pub(crate) fn parse_candidates(stdout: &str) -> Result<BTreeSet<u32>, FsError> {
    stdout
        .lines()
        .filter(|l| !l.is_empty())
        .map(|line| {
            line.strip_prefix("/proc/")
                .and_then(|r| r.strip_suffix("/mountinfo"))
                .and_then(|pid| pid.parse::<u32>().ok())
                .ok_or_else(|| FsError::Parse(format!("unexpected mountinfo scan row {line:?}")))
        })
        .collect()
}

/// Parse `docker inspect --format '{{.State.Pid}} {{.Id}} {{.Name}}'` rows.
/// A pid of `0` (not running) is skipped.
pub(crate) fn parse_containers(stdout: &str) -> Result<Vec<(u32, ContainerRef)>, FsError> {
    let mut out = Vec::new();
    for line in stdout.lines().filter(|l| !l.is_empty()) {
        let bad = || FsError::Parse(format!("unexpected docker inspect row {line:?}"));
        let mut parts = line.splitn(3, ' ');
        let (Some(pid), Some(id), Some(name)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(bad());
        };
        let pid: u32 = pid.parse().map_err(|_| bad())?;
        if pid == 0 {
            continue;
        }
        out.push((
            pid,
            ContainerRef {
                name: name.strip_prefix('/').unwrap_or(name).to_string(),
                id: id.to_string(),
            },
        ));
    }
    Ok(out)
}

/// Which pid a `/proc/<pid|self>/<suffix>` path names; `None` for `self`.
fn pid_of(path: &str, suffix: &str) -> Result<Option<u32>, FsError> {
    let bad = || FsError::Parse(format!("unexpected /proc path {path:?}"));
    let middle = path
        .strip_prefix("/proc/")
        .and_then(|r| r.strip_suffix(suffix))
        .and_then(|r| r.strip_suffix('/'))
        .ok_or_else(bad)?;
    if middle == "self" {
        return Ok(None);
    }
    middle.parse::<u32>().map(Some).map_err(|_| bad())
}

/// The namespace ids from `stat -L --printf '%n\t%i\n'` over `ns/mnt` links:
/// `(host namespace, pid → namespace)`.
pub(crate) fn parse_namespaces(stdout: &str) -> Result<(Option<u64>, BTreeMap<u32, u64>), FsError> {
    let mut host = None;
    let mut map = BTreeMap::new();
    for line in stdout.lines().filter(|l| !l.is_empty()) {
        let bad = || FsError::Parse(format!("unexpected namespace row {line:?}"));
        let (path, ino) = line.split_once('\t').ok_or_else(bad)?;
        let ino: u64 = ino.parse().map_err(|_| bad())?;
        match pid_of(path, "ns/mnt")? {
            None => host = Some(ino),
            Some(pid) => {
                map.insert(pid, ino);
            }
        }
    }
    Ok((host, map))
}

/// Parse `tail -v -n +1` over several mountinfo files into `pid → rows`. A pid
/// has an entry for every file `tail` opened, even an empty one; a file it
/// could not open has none.
pub(crate) fn parse_tail(stdout: &str) -> Result<BTreeMap<u32, Vec<MountEntry>>, FsError> {
    let mut out: BTreeMap<u32, Vec<MountEntry>> = BTreeMap::new();
    let mut current: Option<u32> = None;
    for line in stdout.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line
            .strip_prefix("==> ")
            .and_then(|l| l.strip_suffix(" <=="))
        {
            let pid = pid_of(header, "mountinfo")?
                .ok_or_else(|| FsError::Parse(format!("unexpected tail header {line:?}")))?;
            out.entry(pid).or_default();
            current = Some(pid);
            continue;
        }
        let pid = current.ok_or_else(|| {
            FsError::Parse(format!("mountinfo row before any file header: {line:?}"))
        })?;
        out.entry(pid)
            .or_default()
            .push(parse_mountinfo_line(line)?);
    }
    Ok(out)
}

/// The pids whose cwd, root or exe is on one of `devs`, from `stat -L
/// --printf '%n\t%d\n'`.
pub(crate) fn parse_open_refs(
    stdout: &str,
    devs: &BTreeSet<DevId>,
) -> Result<BTreeSet<u32>, FsError> {
    let mut out = BTreeSet::new();
    for line in stdout.lines().filter(|l| !l.is_empty()) {
        let bad = || FsError::Parse(format!("unexpected reference row {line:?}"));
        let (path, dev) = line.split_once('\t').ok_or_else(bad)?;
        let dev: u64 = dev.parse().map_err(|_| bad())?;
        let (base, _link) = path.rsplit_once('/').ok_or_else(bad)?;
        let pid = base
            .strip_prefix("/proc/")
            .and_then(|p| p.parse::<u32>().ok())
            .ok_or_else(bad)?;
        if devs.contains(&DevId::from_dev_t(dev)) {
            out.insert(pid);
        }
    }
    Ok(out)
}

/// Everything the classifier needs, gathered by [`scan`].
#[derive(Debug)]
pub(crate) struct Observations {
    pub host_ns: u64,
    pub candidates: BTreeSet<u32>,
    pub ns_of: BTreeMap<u32, u64>,
    /// Rows within the dataset, per non-host namespace that has any.
    pub ns_mounts: BTreeMap<u64, Vec<MountEntry>>,
    pub open_pids: BTreeSet<u32>,
    pub containers: Vec<(u32, ContainerRef)>,
}

/// Classify the namespaces in `obs` (see the module docs).
pub(crate) fn classify(obs: &Observations) -> Vec<MountHolder> {
    let mut by_ns: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
    for pid in &obs.candidates {
        if let Some(ns) = obs.ns_of.get(pid) {
            by_ns.entry(*ns).or_default().push(*pid);
        }
    }
    let container_of = |ns: u64| {
        obs.containers
            .iter()
            .find(|(pid, _)| obs.ns_of.get(pid) == Some(&ns))
            .map(|(_, c)| c.clone())
    };

    let mut holders = Vec::new();
    for (ns, pids) in by_ns {
        let open = pids.iter().find(|p| obs.open_pids.contains(p)).copied();
        let host = ns == obs.host_ns;
        let (mount_points, independent) = if host {
            (Vec::new(), false)
        } else {
            match obs.ns_mounts.get(&ns) {
                Some(rows) if !rows.is_empty() => (
                    rows.iter().map(|r| r.mount_point.clone()).collect(),
                    rows.iter().any(|r| !r.follows_a_master()),
                ),
                // A substring match with no real mount of the dataset.
                _ => continue,
            }
        };
        if host && open.is_none() {
            continue;
        }
        let container = if host { None } else { container_of(ns) };
        let class = match (&container, open) {
            (Some(_), _) => HolderClass::Container,
            (None, Some(_)) => HolderClass::OpenProc,
            (None, None) => HolderClass::NsOnly,
        };
        holders.push(MountHolder {
            class,
            pid: open.unwrap_or(pids[0]),
            mnt_ns: ns,
            host_namespace: host,
            container,
            independent_mount: independent,
            open_reference: open.is_some(),
            mount_points,
        });
    }
    holders
}

// ---------------------------------------------------------------------------
// Remote scan
// ---------------------------------------------------------------------------

/// Run a read whose non-zero exit is a failure.
async fn read(mgr: &ZfsManager, cmd: &RemoteCmd, context: &str) -> Result<String, FsError> {
    mgr.run_checked(cmd, context).await.map(|out| out.stdout)
}

/// Append `/proc/<pid><suffix>` as one word; the pid is a number this scan
/// parsed, never caller input.
fn push_proc(cmd: RemoteCmd, pid: u32, suffix: Frag) -> Result<RemoteCmd, SshError> {
    cmd.arg_glued(frag!("/proc/"), &pid.to_string(), suffix)
}

/// Did `e` fail to reach the node, rather than a command run on it failing?
fn node_unreachable(e: &FsError) -> bool {
    matches!(
        e.ssh_source(),
        Some(SshError::Connection { .. } | SshError::Timeout { .. })
    )
}

/// The running containers, or `None` when Docker cannot be queried.
///
/// A failure to reach the node is an error (the caller reports the node as
/// unreachable, as for any other command); Docker being absent, stopped or
/// unusable by this user is not — attribution is then unknown, and blocking
/// does not depend on it.
async fn containers(mgr: &ZfsManager) -> Result<Option<Vec<(u32, ContainerRef)>>, FsError> {
    let ps = RemoteCmd::new("docker")?.push_literal(frag!("ps -q --no-trunc"));
    let ids = match read(mgr, &ps, "Failed to list containers").await {
        Ok(ids) => ids,
        Err(e) if node_unreachable(&e) => return Err(e),
        Err(_) => return Ok(None),
    };
    let ids: Vec<&str> = ids.lines().filter(|l| !l.is_empty()).collect();
    if ids
        .iter()
        .any(|id| !id.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(FsError::Parse(format!(
            "unexpected docker ps output {ids:?}"
        )));
    }
    if ids.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let mut inspect = RemoteCmd::new("docker")?
        .push_literal(frag!("inspect --format '{{.State.Pid}} {{.Id}} {{.Name}}'"));
    for id in &ids {
        inspect = inspect.operand(id)?;
    }
    match read(mgr, &inspect, "Failed to inspect containers").await {
        Ok(out) => Ok(Some(parse_containers(&out)?)),
        Err(e) if node_unreachable(&e) => Err(e),
        // A container that exited between `ps` and `inspect` fails the
        // whole inspect; attribution is then unknown rather than wrong.
        Err(_) => Ok(None),
    }
}

/// Scan `mgr`'s node for namespaces holding `dataset` (see the module docs).
/// `host_devs` are the devices of the dataset's host-side mounts.
///
/// # Errors
/// [`FsError::ZfsOp`] (typed cause kept) for a transport failure or a command
/// that failed, including a `/proc` that hides other users' processes;
/// [`FsError::Parse`] for output the parsers refuse; [`FsError::Zfs`] when the
/// host's own mount namespace cannot be read (the elevated `stat` is not
/// granted) or a namespace's mount table cannot be read at all.
pub(crate) async fn scan(
    mgr: &ZfsManager,
    dataset: &str,
    host_devs: &[DevId],
) -> Result<HolderScan, FsError> {
    let guard = mgr.guard();

    // 1. Candidates. `|| true`: grep exits 1 for no match and 2 when a pid
    // exits mid-scan; the candidates it did print are still the answer. The
    // closing `test -r` is what makes "no candidates" mean "looked and found
    // none": without it a /proc that hides other users' processes reads the
    // same.
    let grep = RemoteCmd::new("grep")?
        .push_literal(frag!("-l -s -F -e"))
        .arg(&encode_octal_escapes(dataset))?
        .push_literal(frag!(
            "-- /proc/[0-9]*/mountinfo || true; \
             test -r /proc/1/mountinfo || { echo 'cannot read /proc/1/mountinfo' >&2; exit 3; }"
        ));
    let candidates = parse_candidates(&read(mgr, &grep, "Failed to scan mount namespaces").await?)?;
    if candidates.is_empty() {
        return Ok(HolderScan {
            holders: Vec::new(),
            containers_known: true,
        });
    }

    // 2. Containers.
    let containers = containers(mgr).await?;
    let containers_known = containers.is_some();
    let containers = containers.unwrap_or_default();

    // 3. Namespace of every candidate and every container init pid.
    let pids: BTreeSet<u32> = candidates
        .iter()
        .copied()
        .chain(containers.iter().map(|(p, _)| *p))
        .collect();
    let pids: Vec<u32> = pids.into_iter().collect();
    let mut host_ns = None;
    let mut ns_of = BTreeMap::new();
    for (i, chunk) in pids.chunks(BATCH).enumerate() {
        let mut cmd = STAT
            .cmd()
            .push_literal(frag!("-L --printf '%n\\t%i\\n' --"));
        if i == 0 {
            cmd = cmd.push_literal(frag!("/proc/self/ns/mnt"));
        }
        for pid in chunk {
            cmd = push_proc(cmd, *pid, frag!("/ns/mnt"))?;
        }
        let cmd = cmd.push_literal(frag!("2>/dev/null || true"));
        let (host, map) =
            parse_namespaces(&read(mgr, &cmd, "Failed to read mount namespaces").await?)?;
        host_ns = host_ns.or(host);
        ns_of.extend(map);
    }
    let host_ns = host_ns.ok_or_else(|| {
        FsError::Zfs(
            "could not read the host's mount namespace; the elevated `stat` used by the holder \
             scan may not be granted on this node"
                .to_string(),
        )
    })?;

    // 4. One mount table per non-host namespace. A process can exit between
    // step 3 and here, and `tail` then prints no header for it: the namespace's
    // next process is tried, and a namespace nothing can be read from is an
    // error, because "no table" must never read as "no mount".
    let mut unread: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
    for pid in &candidates {
        if let Some(ns) = ns_of.get(pid)
            && *ns != host_ns
        {
            unread.entry(*ns).or_default().push(*pid);
        }
    }
    let mut tables: BTreeMap<u64, Vec<MountEntry>> = BTreeMap::new();
    for _ in 0..TABLE_ROUNDS {
        // The next process of every namespace still unread.
        let mut reps: BTreeMap<u32, u64> = BTreeMap::new();
        for (ns, pids) in &mut unread {
            if !pids.is_empty() {
                reps.insert(pids.remove(0), *ns);
            }
        }
        if reps.is_empty() {
            break;
        }
        let rep_pids: Vec<u32> = reps.keys().copied().collect();
        let mut rows_of: BTreeMap<u32, Vec<MountEntry>> = BTreeMap::new();
        for chunk in rep_pids.chunks(BATCH) {
            let mut cmd = RemoteCmd::new("tail")?.push_literal(frag!("-v -n +1 --"));
            for pid in chunk {
                cmd = push_proc(cmd, *pid, frag!("/mountinfo"))?;
            }
            let cmd = cmd.push_literal(frag!("2>/dev/null || true"));
            rows_of.extend(parse_tail(
                &read(mgr, &cmd, "Failed to read mount tables").await?,
            )?);
        }
        for (pid, ns) in reps {
            if let Some(rows) = rows_of.remove(&pid) {
                tables.insert(ns, rows);
                unread.remove(&ns);
            }
        }
        if unread.is_empty() {
            break;
        }
    }
    if let Some(ns) = unread.keys().next() {
        return Err(FsError::Zfs(format!(
            "could not read the mount table of mount namespace {ns}: its processes exited while \
             the scan ran; run it again"
        )));
    }
    let mut ns_mounts: BTreeMap<u64, Vec<MountEntry>> = BTreeMap::new();
    let mut devs: BTreeSet<DevId> = host_devs.iter().copied().collect();
    for (ns, rows) in tables {
        let rows: Vec<MountEntry> = rows
            .into_iter()
            .filter(|r| r.is_zfs_mount_within(dataset) && guard.shows_dataset_name(&r.source))
            .collect();
        devs.extend(rows.iter().map(|r| r.dev));
        if !rows.is_empty() {
            ns_mounts.insert(ns, rows);
        }
    }

    // 5. References from every candidate in a namespace that matters.
    let relevant: Vec<u32> = candidates
        .iter()
        .copied()
        .filter(|p| {
            ns_of
                .get(p)
                .is_some_and(|ns| *ns == host_ns || ns_mounts.contains_key(ns))
        })
        .collect();
    let mut open_pids = BTreeSet::new();
    if !devs.is_empty() {
        for chunk in relevant.chunks(BATCH) {
            let mut cmd = STAT
                .cmd()
                .push_literal(frag!("-L --printf '%n\\t%d\\n' --"));
            for pid in chunk {
                cmd = push_proc(cmd, *pid, frag!("/cwd"))?;
                cmd = push_proc(cmd, *pid, frag!("/root"))?;
                cmd = push_proc(cmd, *pid, frag!("/exe"))?;
            }
            let cmd = cmd.push_literal(frag!("2>/dev/null || true"));
            open_pids.extend(parse_open_refs(
                &read(mgr, &cmd, "Failed to read process references").await?,
                &devs,
            )?);
        }
    }

    let obs = Observations {
        host_ns,
        candidates,
        ns_of,
        ns_mounts,
        open_pids,
        containers,
    };
    Ok(HolderScan {
        holders: classify(&obs),
        containers_known,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::fs::guard::{Namespace, PathGuard};
    use crate::fs::mountinfo::parse_mountinfo_line;
    use crate::ssh::{MockSshRunner, SshOutput};

    fn row(optional: &str, mp: &str, source: &str) -> MountEntry {
        parse_mountinfo_line(&format!("1 2 0:217 / {mp} rw {optional}- zfs {source} rw")).unwrap()
    }

    fn obs() -> Observations {
        Observations {
            host_ns: 1,
            candidates: [10, 11, 20, 30, 40].into(),
            ns_of: [(10, 1), (11, 1), (20, 2), (30, 3), (40, 4), (99, 2)].into(),
            ns_mounts: [
                (2, vec![row("", "/data", "tank/app")]),
                (3, vec![row("master:5 ", "/tank/app", "tank/app")]),
                (4, vec![row("", "/srv", "tank/app/db")]),
            ]
            .into(),
            open_pids: BTreeSet::new(),
            containers: vec![(
                99,
                ContainerRef {
                    name: "kopia".into(),
                    id: "abc".into(),
                },
            )],
        }
    }

    #[test]
    fn classifies_container_propagated_and_independent_namespaces() {
        let holders = classify(&obs());
        assert_eq!(
            holders.len(),
            3,
            "host namespace without a reference is not a holder"
        );
        let c = holders.iter().find(|h| h.mnt_ns == 2).unwrap();
        assert_eq!(c.class, HolderClass::Container);
        assert_eq!(c.container.as_ref().unwrap().name, "kopia");
        assert!(c.independent_mount && c.blocks_destroy());
        let p = holders.iter().find(|h| h.mnt_ns == 3).unwrap();
        assert_eq!(p.class, HolderClass::NsOnly);
        assert!(!p.independent_mount && !p.blocks_destroy());
        let i = holders.iter().find(|h| h.mnt_ns == 4).unwrap();
        assert_eq!(i.class, HolderClass::NsOnly);
        assert!(
            i.blocks_destroy(),
            "an independent mount keeps the superblock busy"
        );
    }

    #[test]
    fn blocking_does_not_depend_on_whether_the_namespace_is_a_container() {
        // The same mount, once attributed to a container and once not (Docker
        // could not be queried), blocks or does not block identically.
        let attributed = classify(&obs());
        let mut o = obs();
        o.containers.clear();
        let unattributed = classify(&o);
        for ns in [2, 3, 4] {
            let a = attributed.iter().find(|h| h.mnt_ns == ns).unwrap();
            let u = unattributed.iter().find(|h| h.mnt_ns == ns).unwrap();
            assert_eq!(a.blocks_destroy(), u.blocks_destroy(), "namespace {ns}");
        }
        assert_eq!(
            unattributed.iter().find(|h| h.mnt_ns == 2).unwrap().class,
            HolderClass::NsOnly
        );
    }

    #[test]
    fn an_open_reference_makes_an_openproc_holder_even_in_the_host_namespace() {
        let mut o = obs();
        o.open_pids = [11, 30].into();
        let holders = classify(&o);
        let host = holders.iter().find(|h| h.host_namespace).unwrap();
        assert_eq!(host.class, HolderClass::OpenProc);
        assert_eq!(host.pid, 11);
        assert!(host.blocks_destroy());
        let p = holders.iter().find(|h| h.mnt_ns == 3).unwrap();
        assert_eq!(p.class, HolderClass::OpenProc);
        assert!(p.blocks_destroy());
    }

    #[test]
    fn a_substring_match_without_a_real_mount_is_dropped() {
        let mut o = obs();
        o.ns_mounts.remove(&4);
        assert!(classify(&o).iter().all(|h| h.mnt_ns != 4));
    }

    #[test]
    fn parsers_accept_their_shapes_and_refuse_others() {
        assert_eq!(
            parse_candidates("/proc/12/mountinfo\n/proc/7/mountinfo\n").unwrap(),
            [7, 12].into()
        );
        assert!(parse_candidates("/proc/self/mountinfo").is_err());

        let (host, map) =
            parse_namespaces("/proc/self/ns/mnt\t4026531841\n/proc/12/ns/mnt\t4026532000\n")
                .unwrap();
        assert_eq!(host, Some(4026531841));
        assert_eq!(map.get(&12), Some(&4026532000));
        assert!(parse_namespaces("/proc/12/ns/mnt 4026532000").is_err());

        let c = parse_containers("4242 abcdef /kopia\n0 fedcba /stopped\n").unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].1.name, "kopia");

        let tail = parse_tail(
            "==> /proc/12/mountinfo <==\n1 2 0:217 / /data rw - zfs tank/app rw\n\n\
             ==> /proc/13/mountinfo <==\n",
        )
        .unwrap();
        assert_eq!(tail[&12].len(), 1);
        assert!(tail[&13].is_empty());
        assert!(parse_tail("1 2 0:217 / /data rw - zfs tank/app rw").is_err());

        let devs: BTreeSet<DevId> = [DevId {
            major: 0,
            minor: 217,
        }]
        .into();
        let open = parse_open_refs(
            "/proc/12/cwd\t217\n/proc/13/cwd\t2049\n/proc/13/exe\t2049\n",
            &devs,
        )
        .unwrap();
        assert_eq!(open, [12].into());
    }

    // ---- scan, against a scripted node ----

    fn ok(stdout: &str) -> Result<SshOutput, SshError> {
        Ok(SshOutput::ok(stdout))
    }

    fn exit(code: i32, stderr: &str) -> Result<SshOutput, SshError> {
        Err(SshError::RemoteExit {
            node: "charlie".into(),
            code,
            stderr: stderr.into(),
        })
    }

    fn node_with(
        responses: Vec<Result<SshOutput, SshError>>,
        guard: PathGuard,
    ) -> (Arc<MockSshRunner>, ZfsManager) {
        let runner = Arc::new(MockSshRunner::new(responses));
        let mgr = ZfsManager::new(runner.clone(), "charlie", "deployer", Vec::new(), None)
            .with_guard(guard);
        (runner, mgr)
    }

    fn open_guard() -> PathGuard {
        PathGuard::builder()
            .allow(Namespace::Dataset, "tank/**")
            .unwrap()
            .build()
    }

    const HOST_NS: &str = "/proc/self/ns/mnt\t1\n";

    #[tokio::test]
    async fn the_needle_is_the_name_as_mountinfo_writes_it() {
        let (runner, mgr) = node_with(vec![ok("")], open_guard());
        let scan = scan(&mgr, "tank/my app", &[]).await.unwrap();
        assert!(scan.holders.is_empty());
        let calls = runner.recorded_calls();
        assert_eq!(calls.len(), 1, "no candidate, nothing further to ask");
        // The shell sees `tank/my\040app`: a space is `\040` in a mountinfo row.
        assert!(
            calls[0]
                .2
                .starts_with(r#"grep -l -s -F -e "tank/my\\040app" -- /proc/[0-9]*/mountinfo"#),
            "{}",
            calls[0].2
        );
    }

    #[tokio::test]
    async fn a_proc_that_hides_other_processes_fails_the_scan_instead_of_finding_none() {
        let (runner, mgr) = node_with(vec![exit(3, "cannot read /proc/1/mountinfo")], open_guard());
        let err = scan(&mgr, "tank/app", &[]).await.unwrap_err();
        assert!(
            err.to_string().contains("cannot read /proc/1/mountinfo"),
            "{err}"
        );
        assert!(matches!(
            err.ssh_source(),
            Some(SshError::RemoteExit { code: 3, .. })
        ));
        let cmd = &runner.recorded_calls()[0].2;
        assert!(cmd.contains("test -r /proc/1/mountinfo"), "{cmd}");
    }

    /// The responses for a namespace-7 candidate set `pids`, up to the point
    /// where the mount tables are read.
    fn upto_tables(pids: &[u32]) -> Vec<Result<SshOutput, SshError>> {
        let grep: String = pids
            .iter()
            .map(|p| format!("/proc/{p}/mountinfo\n"))
            .collect();
        let ns: String = pids
            .iter()
            .map(|p| format!("/proc/{p}/ns/mnt\t7\n"))
            .collect();
        vec![
            ok(&grep),
            ok(""), // docker ps: no containers
            ok(&format!("{HOST_NS}{ns}")),
        ]
    }

    fn table(pid: u32) -> String {
        format!("==> /proc/{pid}/mountinfo <==\n1 2 0:217 / /data rw - zfs tank/app rw\n")
    }

    #[tokio::test]
    async fn a_namespace_representative_that_exited_is_replaced_by_the_next_process() {
        let mut responses = upto_tables(&[20, 21]);
        responses.push(ok("")); // tail 20: gone, no header
        responses.push(ok(&table(21))); // tail 21
        responses.push(ok("")); // references
        let (runner, mgr) = node_with(responses, open_guard());
        let scan = scan(&mgr, "tank/app", &[]).await.unwrap();
        assert_eq!(scan.holders.len(), 1, "the container's mount is not lost");
        let h = &scan.holders[0];
        assert_eq!(h.mnt_ns, 7);
        assert!(h.independent_mount && h.blocks_destroy());
        let tails: Vec<String> = runner
            .recorded_calls()
            .into_iter()
            .map(|c| c.2)
            .filter(|c| c.starts_with("tail"))
            .collect();
        assert_eq!(tails.len(), 2);
        assert!(tails[0].contains("/proc/20/mountinfo"), "{tails:?}");
        assert!(tails[1].contains("/proc/21/mountinfo"), "{tails:?}");
    }

    #[tokio::test]
    async fn a_namespace_that_cannot_be_read_is_an_error_not_no_mount() {
        let mut responses = upto_tables(&[20, 21, 22]);
        responses.extend([ok(""), ok(""), ok("")]); // every tail finds its process gone
        let (_, mgr) = node_with(responses, open_guard());
        let err = scan(&mgr, "tank/app", &[]).await.unwrap_err();
        assert!(
            err.to_string()
                .contains("could not read the mount table of mount namespace 7"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn mounts_of_datasets_the_guard_hides_are_not_reported() {
        let guard = PathGuard::builder()
            .allow(Namespace::Dataset, "tank/**")
            .unwrap()
            .block(Namespace::Dataset, "tank/app/vault")
            .unwrap()
            .build();
        let mut responses = upto_tables(&[20]);
        responses.push(ok(
            "==> /proc/20/mountinfo <==\n1 2 0:218 / /vault rw - zfs tank/app/vault rw\n",
        ));
        // No visible mount: no devices to look for references on, so no
        // further command.
        let (_, mgr) = node_with(responses, guard);
        let scan = scan(&mgr, "tank/app", &[]).await.unwrap();
        assert!(scan.holders.is_empty(), "{:?}", scan.holders);
    }

    #[tokio::test]
    async fn docker_being_unusable_is_unknown_but_an_unreachable_node_is_an_error() {
        // `docker ps` exits non-zero: attribution unknown, the scan goes on.
        let mut responses = vec![ok("/proc/20/mountinfo\n"), exit(1, "docker: not found")];
        responses.push(ok(&format!("{HOST_NS}/proc/20/ns/mnt\t7\n")));
        responses.push(ok(&table(20)));
        responses.push(ok(""));
        let (_, mgr) = node_with(responses, open_guard());
        let scan = scan(&mgr, "tank/app", &[]).await.unwrap();
        assert!(!scan.containers_known);
        assert_eq!(scan.holders.len(), 1);

        // A dropped connection is not "Docker unavailable".
        let (_, mgr) = node_with(
            vec![
                ok("/proc/20/mountinfo\n"),
                Err(SshError::connection("charlie", "refused")),
            ],
            open_guard(),
        );
        let err = scan_err(&mgr).await;
        assert!(matches!(
            err.ssh_source(),
            Some(SshError::Connection { .. })
        ));
    }

    async fn scan_err(mgr: &ZfsManager) -> FsError {
        scan(mgr, "tank/app", &[]).await.unwrap_err()
    }
}
