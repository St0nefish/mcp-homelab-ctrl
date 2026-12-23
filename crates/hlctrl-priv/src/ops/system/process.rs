//! Which processes hold the memory, and which container each belongs to.
//!
//! Resident memory comes from `/proc/<pid>/status`, which every caller may
//! read. GPU memory comes from up to three places:
//!
//! - NVIDIA: `nvidia-smi`'s compute processes.
//! - AMD, ROCm: amdkfd's `/sys/class/kfd/kfd/proc/<pid>/vram_<gpu id>`.
//! - AMD, anything on a render node (Vulkan, VA-API): the `drm-*` keys of
//!   `/proc/<pid>/fdinfo`. The kernel guards these with the ptrace check, so
//!   a process may be refused even to root; the count of those is reported.
//!
//! A ROCm process can appear in both AMD sources, which then describe the
//! same allocations, so they are never added ([`Held::with_kfd`]).
//!
//! The command line is never read.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use super::host::kb_line;
use super::{attr, missing, nvidia, text};
use crate::docker;
use crate::exec::{CaptureLimits, Captured, Programs};
use crate::fsops::FsOpError;
use crate::proto::error::HelperError;
use crate::proto::system_ops::{
    GpuStats, GpuVendor, ProcessGpu, ProcessRow, ProcessStats, Unavailable,
};
use crate::zfs::procfs::ProcRoot;

/// The most entries of `/proc` looked at.
const PROCESSES_MAX: usize = 65_536;
/// The most fds of one process looked at.
const FDS_MAX: usize = 8192;
/// How long the fdinfo scan may take. A refused process costs a few retries
/// (`ProcRoot`), so a node full of them must not hold the answer up.
const FDINFO_BUDGET: Duration = Duration::from_secs(3);
/// How long `docker ps` may take.
const DOCKER_TIMEOUT: Duration = Duration::from_secs(10);
/// The most KFD topology nodes looked at.
const KFD_NODES_MAX: usize = 256;

pub(super) struct Sources<'a> {
    pub proc: &'a ProcRoot,
    pub sys: Option<&'a ProcRoot>,
    pub programs: &'a Programs,
    pub gpus: &'a [GpuStats],
    /// `nvidia-smi` answered for the GPUs, so it is worth asking again.
    pub ask_nvidia: bool,
}

/// VRAM and GTT of one process on one GPU.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Held {
    pub(super) vram: u64,
    pub(super) gtt: Option<u64>,
}

impl Held {
    /// These fdinfo figures, with amdkfd's `vram` for the same process and
    /// GPU. amdkfd counts what was asked for as VRAM, which on an APU the
    /// driver places in GTT; fdinfo tells where it is. So fdinfo stands when it
    /// accounts for that much in either place, and amdkfd's figure is used
    /// only when it knows of more.
    pub(super) fn with_kfd(self, vram: u64) -> Self {
        if self.vram.saturating_add(self.gtt.unwrap_or(0)) >= vram {
            self
        } else {
            Self {
                vram: self.vram.max(vram),
                ..self
            }
        }
    }
}

type ByGpu = BTreeMap<String, Held>;

/// The `top` largest holders of RAM and of GPU memory.
pub(super) fn top(s: &Sources<'_>, top: usize, unavailable: &mut Vec<Unavailable>) -> ProcessStats {
    let mut rows = match s.proc.list(".", PROCESSES_MAX) {
        Ok(Some(l)) => l
            .entries
            .into_iter()
            .filter_map(|e| e.name.ok()?.parse::<u32>().ok())
            .filter_map(|pid| parse_status(pid, &status(s.proc, pid)?))
            .collect::<Vec<_>>(),
        Ok(None) => Vec::new(),
        Err(e) => {
            unavailable.push(missing("processes", e.to_string()));
            return ProcessStats::default();
        }
    };
    rows.sort_by(|a, b| b.rss.cmp(&a.rss).then(a.pid.cmp(&b.pid)));

    let mut held = gpu_memory(s, &rows, unavailable);
    for r in &mut rows {
        if let Some(gpus) = held.remove(&r.pid) {
            r.gpus = gpus
                .into_iter()
                .filter(|(_, h)| h.vram > 0 || h.gtt.unwrap_or(0) > 0)
                .map(|(gpu, h)| ProcessGpu {
                    gpu,
                    vram: h.vram,
                    gtt: h.gtt,
                })
                .collect();
        }
    }
    let on_gpu = |r: &ProcessRow| {
        r.gpus
            .iter()
            .map(|g| g.vram.saturating_add(g.gtt.unwrap_or(0)))
            .fold(0, u64::saturating_add)
    };
    let mut by_gpu_memory: Vec<ProcessRow> =
        rows.iter().filter(|r| on_gpu(r) > 0).cloned().collect();
    by_gpu_memory.sort_by(|a, b| on_gpu(b).cmp(&on_gpu(a)).then(a.pid.cmp(&b.pid)));
    by_gpu_memory.truncate(top);
    rows.truncate(top);

    let mut out = ProcessStats {
        by_memory: rows,
        by_gpu_memory,
    };
    name_containers(s, &mut out, unavailable);
    out
}

/// `/proc/<pid>/status`. A process names itself with any bytes it likes, and
/// the kernel cuts the name at 15 of them, inside a character if need be; that
/// must not drop the process, so bytes that are not UTF-8 are replaced.
fn status(proc: &ProcRoot, pid: u32) -> Option<String> {
    let bytes = proc
        .read(&format!("{pid}/status"), super::SMALL_FILE_MAX)
        .ok()??;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// The memory rows of `/proc/<pid>/status`; `None` for a kernel thread, which
/// has none.
pub(super) fn parse_status(pid: u32, s: &str) -> Option<ProcessRow> {
    let mut r = ProcessRow {
        pid,
        ..Default::default()
    };
    let mut rss = None;
    for line in s.lines() {
        if let Some(name) = line.strip_prefix("Name:\t") {
            r.name = name.to_string();
        } else if let Some((key, v)) = kb_line(line) {
            match key {
                "VmRSS" => rss = Some(v),
                "RssAnon" => r.rss_anon = v,
                "RssFile" => r.rss_file = v,
                "RssShmem" => r.rss_shmem = v,
                "VmLck" => r.locked = v,
                "VmSwap" => r.swap = v,
                _ => {}
            }
        }
    }
    r.rss = rss?;
    Some(r)
}

fn gpu_memory(
    s: &Sources<'_>,
    rows: &[ProcessRow],
    unavailable: &mut Vec<Unavailable>,
) -> HashMap<u32, ByGpu> {
    let mut held: HashMap<u32, ByGpu> = HashMap::new();
    if s.ask_nvidia {
        match nvidia::apps(s.programs) {
            Ok((apps, untold)) => {
                if untold > 0 {
                    unavailable.push(missing(
                        "process_gpu_memory",
                        format!("nvidia-smi does not tell the memory of {untold} processes"),
                    ));
                }
                for (pid, gpu, vram) in apps {
                    held.entry(pid).or_default().entry(gpu).or_default().vram += vram;
                }
            }
            Err(reason) => unavailable.push(missing("process_gpu_memory", reason)),
        }
    }
    if !s.gpus.iter().any(|g| g.vendor == GpuVendor::Amd) {
        return held;
    }
    let kfd = s.sys.map(kfd_gpus).unwrap_or_default();
    let started = Instant::now();
    let (mut refused, mut skipped) = (0u32, 0u32);
    for r in rows {
        let mut gpus = s
            .sys
            .map(|sys| kfd_memory(sys, &kfd, r.pid))
            .unwrap_or_default();
        if started.elapsed() < FDINFO_BUDGET {
            match drm_memory(s.proc, r.pid) {
                Ok(drm) => {
                    for (gpu, h) in drm {
                        let kfd = gpus.get(&gpu).map_or(0, |k| k.vram);
                        gpus.insert(gpu, h.with_kfd(kfd));
                    }
                }
                Err(_) => refused += 1,
            }
        } else {
            skipped += 1;
        }
        if !gpus.is_empty() {
            held.entry(r.pid).or_default().extend(gpus);
        }
    }
    if refused + skipped > 0 {
        unavailable.push(missing(
            "process_gpu_memory",
            format!(
                "the open GPU files of {} of {} processes could not be read ({refused} refused, \
                 {skipped} not reached in time); only their ROCm memory is counted",
                refused + skipped,
                rows.len()
            ),
        ));
    }
    held
}

/// amdkfd's GPU ids, each with its PCI address.
fn kfd_gpus(sys: &ProcRoot) -> Vec<(String, String)> {
    let base = "class/kfd/kfd/topology/nodes";
    let Ok(Some(nodes)) = sys.list(base, KFD_NODES_MAX) else {
        return Vec::new();
    };
    nodes
        .entries
        .into_iter()
        .filter_map(|e| {
            let n = e.name.ok()?;
            // A CPU node has the id 0.
            let id = attr(sys, &format!("{base}/{n}/gpu_id")).filter(|i| i != "0")?;
            let props = text(sys, &format!("{base}/{n}/properties"))?;
            Some((id, kfd_pci_address(&props)?))
        })
        .collect()
}

/// The PCI address in a topology node's `properties`: `domain`, and
/// `location_id` with the bus in the high byte and device and function below.
pub(super) fn kfd_pci_address(props: &str) -> Option<String> {
    let get = |want: &str| {
        props.lines().find_map(|l| {
            let (k, v) = l.split_once(' ')?;
            (k == want).then(|| v.parse::<u32>().ok())?
        })
    };
    let loc = get("location_id")?;
    let domain = get("domain").unwrap_or(0);
    Some(format!(
        "{domain:04x}:{:02x}:{:02x}.{}",
        (loc >> 8) & 0xff,
        (loc >> 3) & 0x1f,
        loc & 0x7
    ))
}

fn kfd_memory(sys: &ProcRoot, gpus: &[(String, String)], pid: u32) -> ByGpu {
    gpus.iter()
        .filter_map(|(id, pci)| {
            let vram = super::number(sys, &format!("class/kfd/kfd/proc/{pid}/vram_{id}"))?;
            Some((pci.clone(), Held { vram, gtt: None }))
        })
        .collect()
}

/// What `pid`'s open DRM files hold. Several fds of one DRM client describe
/// the same memory, so each client counts once.
fn drm_memory(proc: &ProcRoot, pid: u32) -> Result<ByGpu, FsOpError> {
    let mut out = ByGpu::new();
    let Some(fds) = proc.list(&format!("{pid}/fd"), FDS_MAX)? else {
        return Ok(out);
    };
    let mut seen = HashSet::new();
    for fd in fds.entries.into_iter().filter_map(|e| e.name.ok()) {
        match proc.read_link(&format!("{pid}/fd/{fd}"))? {
            Some(t) if t.starts_with(b"/dev/dri/") => {}
            _ => continue,
        }
        let Some(info) = text(proc, &format!("{pid}/fdinfo/{fd}")) else {
            continue;
        };
        let Some(c) = parse_fdinfo(&info) else {
            continue;
        };
        if seen.insert((c.gpu.clone(), c.client)) {
            let e = out.entry(c.gpu).or_default();
            e.vram += c.held.vram;
            e.gtt = Some(e.gtt.unwrap_or(0) + c.held.gtt.unwrap_or(0));
        }
    }
    Ok(out)
}

/// One DRM client of an amdgpu device.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct DrmClient {
    pub(super) gpu: String,
    pub(super) client: String,
    pub(super) held: Held,
}

/// The `drm-*` keys of an fdinfo file; `None` when it is not amdgpu's.
/// `drm-memory-<region>` is amdgpu's own name for the resident size, and
/// `drm-resident-<region>` the common one; either may be missing.
pub(super) fn parse_fdinfo(s: &str) -> Option<DrmClient> {
    let keys: HashMap<&str, &str> = s.lines().filter_map(|l| l.split_once(":\t")).collect();
    if *keys.get("drm-driver")? != "amdgpu" {
        return None;
    }
    let bytes = |region: &str| {
        ["drm-resident-", "drm-memory-"].iter().find_map(|prefix| {
            let v = keys.get(format!("{prefix}{region}").as_str())?;
            let mut f = v.split_ascii_whitespace();
            let n: u64 = f.next()?.parse().ok()?;
            Some(n.saturating_mul(match f.next() {
                None => 1,
                Some("KiB") => 1024,
                Some("MiB") => 1024 * 1024,
                Some(_) => return None,
            }))
        })
    };
    Some(DrmClient {
        gpu: (*keys.get("drm-pdev")?).to_string(),
        client: (*keys.get("drm-client-id")?).to_string(),
        held: Held {
            vram: bytes("vram").unwrap_or(0),
            gtt: bytes("gtt"),
        },
    })
}

/// The container id in a `/proc/<pid>/cgroup`: the first 64 hex digits that
/// stand alone. For a container inside a container that is the outer one,
/// which is the one docker lists.
pub(super) fn container_id(cgroup: &str) -> Option<&str> {
    cgroup
        .split(|c: char| !c.is_ascii_alphanumeric())
        .find(|w| w.len() == 64 && w.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The running containers' names by id. Bounded well below docker's usual
/// limit: a hung dockerd is a likely reason to ask for these stats at all.
fn container_names(programs: &Programs) -> Result<HashMap<String, String>, HelperError> {
    let limits = CaptureLimits {
        timeout: DOCKER_TIMEOUT,
        ..Default::default()
    };
    let out = docker::cmd(docker::docker(programs)?)
        .lits(&["ps", "--no-trunc", "--format", docker::parse::PS_FORMAT])
        .capture(&limits)
        .and_then(Captured::success)
        .map_err(HelperError::from)?;
    let rows = docker::parse::ps(out.stdout_bytes()).map_err(|e| docker::bad_output(&e))?;
    Ok(rows.into_iter().map(|e| (e.row.id, e.row.name)).collect())
}

fn name_containers(s: &Sources<'_>, out: &mut ProcessStats, unavailable: &mut Vec<Unavailable>) {
    let mut ids: HashMap<u32, String> = HashMap::new();
    for r in out.by_memory.iter().chain(&out.by_gpu_memory) {
        if let Some(id) = text(s.proc, &format!("{}/cgroup", r.pid))
            .as_deref()
            .and_then(container_id)
        {
            ids.insert(r.pid, id.to_string());
        }
    }
    if ids.is_empty() {
        return;
    }
    let names: HashMap<String, String> = match container_names(s.programs) {
        Ok(names) => names,
        Err(e) => {
            unavailable.push(missing("containers", e.to_string()));
            return;
        }
    };
    for r in out.by_memory.iter_mut().chain(&mut out.by_gpu_memory) {
        r.container = ids.get(&r.pid).and_then(|id| names.get(id)).cloned();
    }
}
