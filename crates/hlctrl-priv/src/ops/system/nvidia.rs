//! NVIDIA figures from `nvidia-smi`: the driver publishes neither memory use
//! nor load in sysfs.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::{BytesSeries, PercentSeries, round1};
use crate::exec::{Cmd, Program, Programs};
use crate::proto::system_ops::{GpuStats, GpuVendor};

const FORMAT: &str = "--format=csv,noheader,nounits";
/// The order [`parse_gpu`] reads.
const GPU_QUERY: &str = "--query-gpu=pci.bus_id,name,memory.total,memory.used,utilization.gpu,utilization.memory,power.draw,temperature.gpu,clocks.sm,clocks.mem";
const APP_QUERY: &str = "--query-compute-apps=gpu_bus_id,pid,used_gpu_memory";
/// A wedged driver makes `nvidia-smi` hang; the rest of the answer must not
/// wait long for it.
const TIMEOUT: Duration = Duration::from_secs(10);
const MIB: u64 = 1024 * 1024;

/// One GPU's figures and samples.
#[derive(Debug, Default)]
pub(super) struct Row {
    name: Option<String>,
    vram_total: Option<u64>,
    vram: BytesSeries,
    busy: PercentSeries,
    memory_busy: PercentSeries,
    power_watts: Option<f64>,
    temperature_c: Option<f64>,
    core_clock_mhz: Option<u64>,
    memory_clock_mhz: Option<u64>,
}

/// `nvidia-smi`'s bus id (`00000000:01:00.0`, upper-case hex, an eight-digit
/// domain) as sysfs names the device (`0000:01:00.0`).
pub(super) fn pci_address(bus_id: &str) -> String {
    let id = bus_id.to_ascii_lowercase();
    match id.split_once(':') {
        Some((domain, rest)) => match u32::from_str_radix(domain, 16) {
            Ok(d) => format!("{d:04x}:{rest}"),
            Err(_) => id,
        },
        None => id,
    }
}

/// A field, or `None` for `[N/A]`, `[Not Supported]` and the like.
fn field<T: std::str::FromStr>(s: &str) -> Option<T> {
    s.parse().ok()
}

/// The fields of one CSV row. `nvidia-smi` separates them with a comma and a
/// space, and quotes nothing.
fn fields(line: &str) -> Vec<&str> {
    line.split(", ").collect()
}

pub(super) fn parse_gpu(out: &str, rows: &mut BTreeMap<String, Row>) -> Result<(), String> {
    for line in out.lines() {
        let f = fields(line);
        let [bus, name, total, used, busy, mem_busy, power, temp, sm, mem] = f[..] else {
            return Err(format!("nvidia-smi printed an unexpected row: {line}"));
        };
        let r = rows.entry(pci_address(bus)).or_default();
        r.name = Some(name.to_string());
        r.vram_total = field::<u64>(total).map(|m| m.saturating_mul(MIB));
        if let Some(m) = field::<u64>(used) {
            r.vram.push(m.saturating_mul(MIB));
        }
        if let Some(p) = field(busy) {
            r.busy.push(p);
        }
        if let Some(p) = field(mem_busy) {
            r.memory_busy.push(p);
        }
        r.power_watts = field(power).map(round1);
        r.temperature_c = field(temp);
        r.core_clock_mhz = field(sm);
        r.memory_clock_mhz = field(mem);
    }
    Ok(())
}

fn query(programs: &Programs, what: &'static str) -> Result<String, String> {
    let program = programs
        .get(Program::NvidiaSmi)
        .map_err(|e| e.to_string())?;
    let limits = crate::exec::CaptureLimits {
        timeout: TIMEOUT,
        ..Default::default()
    };
    let out = Cmd::new(program)
        .lits(&[what, FORMAT])
        .capture(&limits)
        .and_then(crate::exec::Captured::success)
        .map_err(|e| e.to_string())?;
    std::str::from_utf8(out.stdout_bytes())
        .map(str::to_string)
        .map_err(|_| "nvidia-smi printed bytes that are not UTF-8".to_string())
}

/// What a window of queries gave.
#[derive(Debug)]
pub(super) struct Sampled {
    pub(super) rows: BTreeMap<String, Row>,
    /// Some queries failed, so a peak may have been missed.
    pub(super) missed: Option<String>,
}

/// Ask every `every` until `deadline`, at least once. A query that fails
/// after one that worked is reported and tried again.
///
/// # Errors
///
/// Why the first query gave nothing.
pub(super) fn sample(
    programs: &Programs,
    every: Duration,
    deadline: Instant,
) -> Result<Sampled, String> {
    let mut rows = BTreeMap::new();
    parse_gpu(&query(programs, GPU_QUERY)?, &mut rows)?;
    let (mut asked, mut failed, mut why) = (1u32, 0u32, String::new());
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        std::thread::sleep(left.min(every));
        asked += 1;
        if let Err(e) = query(programs, GPU_QUERY).and_then(|out| parse_gpu(&out, &mut rows)) {
            failed += 1;
            why = e;
        }
    }
    let missed = (failed > 0).then(|| {
        format!(
            "{failed} of {asked} nvidia-smi queries failed, so a peak may be missing; the last: {why}"
        )
    });
    Ok(Sampled { rows, missed })
}

/// Put the figures on the GPUs the PCI bus listed; one it did not list is
/// added.
pub(super) fn merge(gpus: &mut Vec<GpuStats>, rows: BTreeMap<String, Row>) {
    for (id, r) in rows {
        let at = gpus.iter().position(|g| g.id == id).unwrap_or_else(|| {
            gpus.push(GpuStats::new(id, GpuVendor::Nvidia));
            gpus.len() - 1
        });
        let g = &mut gpus[at];
        g.name = r.name;
        g.vram_total = r.vram_total;
        g.vram_used = r.vram.gauge();
        g.busy_percent = r.busy.gauge();
        g.memory_busy_percent = r.memory_busy.gauge();
        g.power_watts = r.power_watts;
        g.temperature_c = r.temperature_c;
        g.core_clock_mhz = r.core_clock_mhz;
        g.memory_clock_mhz = r.memory_clock_mhz;
    }
}

/// One compute process on one GPU: its pid, the GPU, its VRAM in bytes.
pub(super) type App = (u32, String, u64);

/// The rows, and how many more there were whose memory the driver does not
/// tell.
pub(super) fn parse_apps(out: &str) -> (Vec<App>, usize) {
    let rows: Vec<App> = out
        .lines()
        .filter_map(|line| {
            let f = fields(line);
            let [bus, pid, used] = f[..] else {
                return None;
            };
            Some((
                field(pid)?,
                pci_address(bus),
                field::<u64>(used)?.saturating_mul(MIB),
            ))
        })
        .collect();
    let untold = out.lines().count() - rows.len();
    (rows, untold)
}

/// The compute processes and their VRAM, as [`parse_apps`].
///
/// # Errors
///
/// Why they could not be asked for.
pub(super) fn apps(programs: &Programs) -> Result<(Vec<App>, usize), String> {
    query(programs, APP_QUERY).map(|out| parse_apps(&out))
}
