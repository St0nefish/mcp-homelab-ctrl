//! CPU and memory from `/proc`, the ZFS ARC, and the CPU temperature.

use super::{BytesSeries, PercentSeries, SMALL_FILE_MAX, attr, number, round1, text};
use crate::ops::helper_error;
use crate::proto::error::HelperError;
use crate::proto::system_ops::{ArcStats, CpuStats, MemoryStats, PercentGauge};
use crate::zfs::procfs::ProcRoot;

/// The most hwmon devices looked at for the CPU temperature.
const HWMON_MAX: usize = 256;
/// The hwmon drivers that report a CPU's temperature.
const CPU_SENSORS: [&str; 3] = ["k10temp", "zenpower", "coretemp"];

/// The jiffies of one CPU, as `/proc/stat` counts them since boot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct CpuTimes {
    total: u64,
    /// `idle` alone; `iowait` is apart.
    idle: u64,
    iowait: u64,
}

impl CpuTimes {
    /// The fields after the `cpuN` label. `guest` and `guest_nice` are
    /// already counted in `user` and `nice`, so only the first eight add up.
    fn parse(fields: &str) -> Option<Self> {
        let v: Vec<u64> = fields
            .split_ascii_whitespace()
            .take(8)
            .map(|f| f.parse().ok())
            .collect::<Option<_>>()?;
        if v.len() < 5 {
            return None;
        }
        Some(Self {
            total: v.iter().sum(),
            idle: v[3],
            iowait: v[4],
        })
    }

    /// Busy and I/O-wait percent since `before`; `None` when no time passed.
    /// `iowait` may go backwards, hence the saturation.
    pub(super) fn since(&self, before: &Self) -> Option<(f64, f64)> {
        let total = self.total.saturating_sub(before.total);
        if total == 0 {
            return None;
        }
        let idle = self.idle.saturating_sub(before.idle);
        let iowait = self.iowait.saturating_sub(before.iowait);
        let pct = |n: u64| (n as f64 * 100.0 / total as f64).clamp(0.0, 100.0);
        Some((
            pct(total.saturating_sub(idle).saturating_sub(iowait)),
            pct(iowait),
        ))
    }
}

/// All CPUs together, then each by its number.
#[derive(Debug, Clone, Default)]
pub(super) struct CpuSample {
    pub(super) all: CpuTimes,
    pub(super) each: Vec<(u32, CpuTimes)>,
}

pub(super) fn parse_stat(s: &str) -> Option<CpuSample> {
    let mut all = None;
    let mut each = Vec::new();
    for line in s.lines() {
        let Some(rest) = line.strip_prefix("cpu") else {
            continue;
        };
        let (label, fields) = rest.split_once(' ')?;
        let times = CpuTimes::parse(fields)?;
        if label.is_empty() {
            all = Some(times);
        } else {
            each.push((label.parse().ok()?, times));
        }
    }
    Some(CpuSample { all: all?, each })
}

/// The `/proc/meminfo` figures this op reports, in bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct MemInfo {
    pub(super) total: u64,
    pub(super) available: u64,
    free: u64,
    cached: u64,
    shmem: u64,
    mlocked: u64,
    swap_total: u64,
    swap_free: u64,
}

/// `Name:   123 kB` as its name and bytes.
pub(super) fn kb_line(line: &str) -> Option<(&str, u64)> {
    let (name, rest) = line.split_once(':')?;
    let mut f = rest.split_ascii_whitespace();
    let n: u64 = f.next()?.parse().ok()?;
    (f.next() == Some("kB")).then(|| (name, n.saturating_mul(1024)))
}

pub(super) fn parse_meminfo(s: &str) -> Option<MemInfo> {
    let mut m = MemInfo::default();
    let (mut total, mut available) = (None, None);
    for (name, v) in s.lines().filter_map(kb_line) {
        match name {
            "MemTotal" => total = Some(v),
            "MemAvailable" => available = Some(v),
            "MemFree" => m.free = v,
            "Cached" => m.cached = v,
            "Shmem" => m.shmem = v,
            "Mlocked" => m.mlocked = v,
            "SwapTotal" => m.swap_total = v,
            "SwapFree" => m.swap_free = v,
            _ => {}
        }
    }
    m.total = total?;
    m.available = available?;
    Some(m)
}

/// `size`, `c_min` and `c_max` of `arcstats` (`name type data` rows).
pub(super) fn parse_arc(s: &str) -> Option<ArcStats> {
    let get = |want: &str| {
        s.lines().find_map(|l| {
            let mut f = l.split_ascii_whitespace();
            (f.next() == Some(want)).then(|| f.nth(1)?.parse().ok())?
        })
    };
    Some(ArcStats {
        size: get("size")?,
        min: get("c_min")?,
        max: get("c_max")?,
    })
}

fn parse_load(s: &str) -> Option<[f64; 3]> {
    let mut f = s.split_ascii_whitespace().map(|v| v.parse().ok());
    Some([f.next()??, f.next()??, f.next()??])
}

fn required<T>(
    proc: &ProcRoot,
    rel: &'static str,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<T, HelperError> {
    let target = format!("/proc/{rel}");
    let bytes = proc
        .read(rel, SMALL_FILE_MAX)
        .map_err(|e| helper_error(e, &target))?
        .ok_or_else(|| HelperError::internal(format!("{target} does not exist")))?;
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(parse)
        .ok_or_else(|| HelperError::internal(format!("{target} does not parse")))
}

/// CPU and memory over the window.
pub(super) struct Sampler {
    first: CpuSample,
    last: CpuSample,
    busy: PercentSeries,
    iowait: PercentSeries,
    mem: MemInfo,
    used: BytesSeries,
    swap_used: BytesSeries,
}

impl Sampler {
    pub(super) fn start(proc: &ProcRoot) -> Result<Self, HelperError> {
        let first = required(proc, "stat", parse_stat)?;
        let mut s = Self {
            last: first.clone(),
            first,
            busy: PercentSeries::default(),
            iowait: PercentSeries::default(),
            mem: MemInfo::default(),
            used: BytesSeries::default(),
            swap_used: BytesSeries::default(),
        };
        s.memory(proc)?;
        Ok(s)
    }

    pub(super) fn sample(&mut self, proc: &ProcRoot) -> Result<(), HelperError> {
        let now = required(proc, "stat", parse_stat)?;
        if let Some((busy, iowait)) = now.all.since(&self.last.all) {
            self.busy.push(busy);
            self.iowait.push(iowait);
        }
        self.last = now;
        self.memory(proc)
    }

    fn memory(&mut self, proc: &ProcRoot) -> Result<(), HelperError> {
        self.mem = required(proc, "meminfo", parse_meminfo)?;
        self.used
            .push(self.mem.total.saturating_sub(self.mem.available));
        self.swap_used
            .push(self.mem.swap_total.saturating_sub(self.mem.swap_free));
        Ok(())
    }

    pub(super) fn finish(self, proc: &ProcRoot, sys: Option<&ProcRoot>) -> (CpuStats, MemoryStats) {
        // The average over the window is the difference of its two ends, not
        // the mean of the samples, which are not equally long.
        let (busy_avg, iowait_avg) = self.last.all.since(&self.first.all).unwrap_or((0.0, 0.0));
        let with_avg = |s: &PercentSeries, avg: f64| PercentGauge {
            avg: round1(avg),
            ..s.gauge().unwrap_or_default()
        };
        let per_thread_percent = self
            .last
            .each
            .iter()
            .map(|(n, t)| {
                self.first
                    .each
                    .iter()
                    .find(|(m, _)| m == n)
                    .and_then(|(_, before)| t.since(before))
                    .map(|(busy, _)| round1(busy))
            })
            .collect::<Vec<_>>();
        let cpu = CpuStats {
            threads: u32::try_from(self.last.each.len()).unwrap_or(u32::MAX),
            busy_percent: with_avg(&self.busy, busy_avg),
            iowait_percent: with_avg(&self.iowait, iowait_avg),
            per_thread_percent,
            load: text(proc, "loadavg").as_deref().and_then(parse_load),
            temperature_c: sys.and_then(cpu_temperature),
        };
        let m = self.mem;
        let memory = MemoryStats {
            total: m.total,
            used: self.used.gauge().unwrap_or_default(),
            available: m.available,
            free: m.free,
            cached: m.cached,
            shmem: m.shmem,
            mlocked: m.mlocked,
            swap_total: m.swap_total,
            swap_used: self.swap_used.gauge().unwrap_or_default(),
            zfs_arc: text(proc, "spl/kstat/zfs/arcstats")
                .as_deref()
                .and_then(parse_arc),
        };
        (cpu, memory)
    }
}

/// The hottest first sensor of the CPU's hwmon devices (one per socket).
fn cpu_temperature(sys: &ProcRoot) -> Option<f64> {
    let dir = sys.list("class/hwmon", HWMON_MAX).ok()??;
    dir.entries
        .iter()
        .filter_map(|e| e.name.as_deref().ok())
        .filter(|n| {
            attr(sys, &format!("class/hwmon/{n}/name"))
                .is_some_and(|d| CPU_SENSORS.contains(&d.as_str()))
        })
        .filter_map(|n| number(sys, &format!("class/hwmon/{n}/temp1_input")))
        .max()
        .map(|milli| round1(milli as f64 / 1000.0))
}
