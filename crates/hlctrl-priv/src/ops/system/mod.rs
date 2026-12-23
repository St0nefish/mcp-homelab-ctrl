//! `system.stats`: CPU, memory and GPU use over a short window
//! ([`crate::proto::system_ops`]).
//!
//! Everything is read from `/proc`, sysfs and, for NVIDIA, two fixed
//! `nvidia-smi` queries. Nothing is written, no lock is taken, and no value
//! of the request reaches a path or an argv.
//!
//! - [`host`] — CPU and memory from `/proc`, the ARC, the CPU temperature.
//! - [`gpu`] — the GPUs by PCI address, and amdgpu's sysfs figures.
//! - [`nvidia`] — `nvidia-smi`.
//! - [`process`] — who holds the memory. The admin's only: the handler does
//!   not look at a process for a tenant.
//!
//! A source that cannot be read costs its own figures and nothing else: they
//! are `null`, with a row in `unavailable`. Only `/proc/stat` and
//! `/proc/meminfo`, which every node has, fail the call.

pub mod gpu;
pub mod host;
pub mod nvidia;
pub mod process;

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::caller::{Caller, CallerKind};
use super::helper_error;
use crate::exec::Programs;
use crate::proto::error::HelperError;
use crate::proto::system_ops::{
    BytesGauge, PercentGauge, SystemStats, SystemStatsResult, TopCount, Unavailable,
};
use crate::server::Dispatcher;
use crate::zfs::procfs::{PROC, ProcRoot};

#[cfg(test)]
mod tests;

/// Between two reads of `/proc` and sysfs.
const SAMPLE_EVERY: Duration = Duration::from_millis(250);
/// Between two starts of `nvidia-smi`, which costs a process each.
const NVIDIA_EVERY: Duration = Duration::from_secs(1);
/// The most a small `/proc` or sysfs file may hold.
const SMALL_FILE_MAX: usize = 1024 * 1024;

/// What `system.stats` reads from; a fixture tree in tests.
pub struct SystemEnv {
    pub programs: Arc<Programs>,
    pub proc_base: String,
    pub sys_base: String,
    pub sample_every: Duration,
    pub nvidia_every: Duration,
}

impl SystemEnv {
    /// The production environment.
    pub fn system(programs: Arc<Programs>) -> Self {
        Self {
            programs,
            proc_base: PROC.to_string(),
            sys_base: "/sys".to_string(),
            sample_every: SAMPLE_EVERY,
            nvidia_every: NVIDIA_EVERY,
        }
    }
}

/// Register `system.stats`.
pub fn register(d: &mut Dispatcher, rt: &Arc<super::Runtime>) {
    let env = SystemEnv::system(rt.programs.clone());
    d.register::<SystemStats, _>(move |_ctx, p| {
        stats(
            &env,
            Duration::from_secs(p.window_seconds.get().into()),
            p.top,
            Caller::of(&p.role).kind(),
        )
    });
}

/// Sample for `window`, then read the processes for an admin.
///
/// # Errors
///
/// `io` when `/proc/stat` or `/proc/meminfo` cannot be read; `internal` when
/// they do not parse.
pub fn stats(
    env: &SystemEnv,
    window: Duration,
    top: TopCount,
    caller: CallerKind,
) -> Result<SystemStatsResult, HelperError> {
    let proc = ProcRoot::open(&env.proc_base).map_err(|e| helper_error(e, &env.proc_base))?;
    let mut unavailable = Vec::new();
    let sys = match ProcRoot::open(&env.sys_base) {
        Ok(s) => Some(s),
        Err(e) => {
            unavailable.push(missing("sysfs", sysfs_reason(&env.sys_base, &e)));
            None
        }
    };
    let mut gpus = match &sys {
        Some(s) => gpu::discover(s, &mut unavailable),
        None => Vec::new(),
    };
    let has_nvidia = gpus.iter().any(gpu::Gpu::is_nvidia);

    let started = Instant::now();
    let deadline = started + window;
    // nvidia-smi can take longer than one sample, so it runs beside the
    // file reads rather than between them.
    let (host, samples, window_ms, nv) = std::thread::scope(|scope| {
        let nv = has_nvidia
            .then(|| scope.spawn(|| nvidia::sample(&env.programs, env.nvidia_every, deadline)));
        let mut host = host::Sampler::start(&proc)?;
        let mut samples = 1;
        if let Some(s) = &sys {
            gpus.iter_mut().for_each(|g| g.sample(s));
        }
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            std::thread::sleep(next_sleep(left, env.sample_every));
            host.sample(&proc)?;
            samples += 1;
            if let Some(s) = &sys {
                gpus.iter_mut().for_each(|g| g.sample(s));
            }
        }
        // Taken before a slow nvidia-smi is waited for: it is the time CPU and
        // memory were sampled over.
        let window_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let nv = nv.map(|h| {
            h.join()
                .unwrap_or_else(|_| Err("the nvidia-smi reader stopped unexpectedly".to_string()))
        });
        Ok::<_, HelperError>((host, samples, window_ms, nv))
    })?;

    let nvidia_ok = matches!(nv, Some(Ok(_)));
    let mut gpus: Vec<_> = gpus.into_iter().map(|g| g.finish(sys.as_ref())).collect();
    match nv {
        Some(Ok(sampled)) => {
            nvidia::merge(&mut gpus, sampled.rows);
            unavailable.extend(sampled.missed.map(|m| missing("nvidia", m)));
        }
        Some(Err(reason)) => unavailable.push(missing("nvidia", reason)),
        None => {}
    }

    let (cpu, memory) = host.finish(&proc, sys.as_ref());
    let is_admin = caller == CallerKind::Admin;
    let processes = (is_admin && top.get() > 0).then(|| {
        process::top(
            &process::Sources {
                proc: &proc,
                sys: sys.as_ref(),
                programs: &env.programs,
                gpus: &gpus,
                ask_nvidia: nvidia_ok,
            },
            top.get() as usize,
            &mut unavailable,
        )
    });
    Ok(SystemStatsResult {
        window_ms,
        samples,
        cpu,
        memory,
        gpus,
        processes,
        processes_withheld: !is_admin,
        unavailable,
    })
}

/// How long to wait for the next sample, `left` before the deadline. The last
/// wait takes the remainder with it: a CPU percentage over a few milliseconds
/// is one or two clock ticks, and would show as a false 0 or 100.
fn next_sleep(left: Duration, every: Duration) -> Duration {
    if left < every + every / 2 {
        left
    } else {
        every
    }
}

/// Why a path of sysfs could not be read. [`ProcRoot`] serves both trees and
/// names its errors after `/proc`, so only the errno is taken from it.
fn sysfs_reason(path: &str, e: &crate::fsops::FsOpError) -> String {
    match e {
        crate::fsops::FsOpError::Syscall { errno, .. } => format!("cannot read {path}: {errno}"),
        other => format!("cannot read {path}: {other}"),
    }
}

fn missing(what: &str, reason: impl Into<String>) -> Unavailable {
    Unavailable {
        what: what.to_string(),
        reason: reason.into(),
    }
}

/// A small text file, or `None` when it is absent, unreadable, too large or
/// not UTF-8. For the optional figures, where each of those means "not told".
fn text(root: &ProcRoot, rel: &str) -> Option<String> {
    String::from_utf8(root.read(rel, SMALL_FILE_MAX).ok()??).ok()
}

/// A sysfs attribute holding one value: its first line.
fn attr(root: &ProcRoot, rel: &str) -> Option<String> {
    text(root, rel)?.lines().next().map(str::to_string)
}

/// A sysfs attribute holding one unsigned number.
fn number(root: &ProcRoot, rel: &str) -> Option<u64> {
    attr(root, rel)?.parse().ok()
}

/// One decimal: the figures are samples, and more digits would only claim
/// precision they do not have.
fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// The running last, sum and peak of a byte count.
#[derive(Debug, Clone, Copy, Default)]
struct BytesSeries {
    last: u64,
    sum: u128,
    peak: u64,
    n: u32,
}

impl BytesSeries {
    fn push(&mut self, v: u64) {
        self.last = v;
        self.sum += u128::from(v);
        self.peak = self.peak.max(v);
        self.n += 1;
    }

    /// `None` when nothing was ever read.
    fn gauge(&self) -> Option<BytesGauge> {
        (self.n > 0).then(|| BytesGauge {
            last: self.last,
            avg: u64::try_from(self.sum / u128::from(self.n)).unwrap_or(u64::MAX),
            peak: self.peak,
        })
    }
}

/// The running last, sum and peak of a percentage.
#[derive(Debug, Clone, Copy, Default)]
struct PercentSeries {
    last: f64,
    sum: f64,
    peak: f64,
    n: u32,
}

impl PercentSeries {
    fn push(&mut self, v: f64) {
        self.last = v;
        self.sum += v;
        self.peak = self.peak.max(v);
        self.n += 1;
    }

    fn gauge(&self) -> Option<PercentGauge> {
        (self.n > 0).then(|| PercentGauge {
            last: round1(self.last),
            avg: round1(self.sum / f64::from(self.n)),
            peak: round1(self.peak),
        })
    }
}
