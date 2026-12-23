//! `system.stats`: what the node's CPU, memory and GPUs are doing, sampled
//! over a short window.
//!
//! The op reads what the kernel and the GPU drivers already publish; it
//! starts nothing that outlives the call. The totals are the same for every
//! caller. The process list names what other projects run, so it is the
//! admin's: a tenant's answer carries `processes: null` and
//! `processes_withheld: true`.
//!
//! A value that could not be read is `null`, never `0`; the reason, where
//! there is one worth telling, is a row of [`SystemStatsResult::unavailable`].

use serde::{Deserialize, Serialize};

use super::method::Method;
use super::ops::Op;
use super::role::Role;

/// The longest window, in seconds.
pub const WINDOW_SECONDS_MAX: u32 = 30;
/// The window of a caller that names none, in seconds.
pub const WINDOW_SECONDS_DEFAULT: u32 = 1;
/// The most processes one list may hold.
pub const TOP_MAX: u32 = 50;
/// The list length of a caller that names none.
pub const TOP_DEFAULT: u32 = 10;

/// `system.stats`.
pub struct SystemStats;

impl Op for SystemStats {
    const METHOD: Method = Method::SystemStats;
    type Params = SystemStatsParams;
    type Result = SystemStatsResult;
}

/// A value outside its range.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{what} must be between {min} and {max}, not {got}")]
pub struct OutOfRange {
    pub what: &'static str,
    pub min: u32,
    pub max: u32,
    pub got: u32,
}

/// How long to sample: 1 to [`WINDOW_SECONDS_MAX`] seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "u32", into = "u32")]
pub struct WindowSeconds(u32);

impl WindowSeconds {
    /// # Errors
    ///
    /// [`OutOfRange`].
    pub fn new(got: u32) -> Result<Self, OutOfRange> {
        if (1..=WINDOW_SECONDS_MAX).contains(&got) {
            Ok(Self(got))
        } else {
            Err(OutOfRange {
                what: "window_seconds",
                min: 1,
                max: WINDOW_SECONDS_MAX,
                got,
            })
        }
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

impl Default for WindowSeconds {
    fn default() -> Self {
        Self(WINDOW_SECONDS_DEFAULT)
    }
}

impl TryFrom<u32> for WindowSeconds {
    type Error = OutOfRange;
    fn try_from(v: u32) -> Result<Self, OutOfRange> {
        Self::new(v)
    }
}

impl From<WindowSeconds> for u32 {
    fn from(v: WindowSeconds) -> u32 {
        v.0
    }
}

/// How many processes each list holds: 0 to [`TOP_MAX`]. With 0 no process
/// is looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "u32", into = "u32")]
pub struct TopCount(u32);

impl TopCount {
    /// # Errors
    ///
    /// [`OutOfRange`].
    pub fn new(got: u32) -> Result<Self, OutOfRange> {
        if got <= TOP_MAX {
            Ok(Self(got))
        } else {
            Err(OutOfRange {
                what: "top",
                min: 0,
                max: TOP_MAX,
                got,
            })
        }
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

impl Default for TopCount {
    fn default() -> Self {
        Self(TOP_DEFAULT)
    }
}

impl TryFrom<u32> for TopCount {
    type Error = OutOfRange;
    fn try_from(v: u32) -> Result<Self, OutOfRange> {
        Self::new(v)
    }
}

impl From<TopCount> for u32 {
    fn from(v: TopCount) -> u32 {
        v.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SystemStatsParams {
    /// Who the request is made for: only the admin gets the process list.
    pub role: Role,
    pub window_seconds: WindowSeconds,
    pub top: TopCount,
}

/// A byte count over the window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct BytesGauge {
    /// The newest sample.
    pub last: u64,
    pub avg: u64,
    /// The highest sample.
    pub peak: u64,
}

/// A percentage over the window, 0 to 100, to one decimal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct PercentGauge {
    pub last: f64,
    pub avg: f64,
    pub peak: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SystemStatsResult {
    /// How long was really sampled.
    pub window_ms: u64,
    /// How many times CPU, memory and AMD GPUs were read.
    pub samples: u32,
    pub cpu: CpuStats,
    pub memory: MemoryStats,
    /// AMD, NVIDIA and Intel GPUs, by PCI address.
    pub gpus: Vec<GpuStats>,
    /// `null` for a tenant, and when `top` is 0.
    #[serde(default)]
    pub processes: Option<ProcessStats>,
    /// The process list was left out because the caller is a tenant.
    pub processes_withheld: bool,
    /// What could not be read, and why.
    pub unavailable: Vec<Unavailable>,
}

/// Something the node could not tell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Unavailable {
    /// What is missing: `nvidia`, `containers`, `process_gpu_memory`, ...
    pub what: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct CpuStats {
    /// Logical CPUs online.
    pub threads: u32,
    /// Time not idle and not waiting for I/O, over all CPUs.
    pub busy_percent: PercentGauge,
    pub iowait_percent: PercentGauge,
    /// The busy average of each online logical CPU over the window, in CPU
    /// number order; an offline CPU has no entry. `null` for one that came
    /// online during the window.
    pub per_thread_percent: Vec<Option<f64>>,
    /// The 1, 5 and 15 minute load averages.
    #[serde(default)]
    pub load: Option<[f64; 3]>,
    #[serde(default)]
    pub temperature_c: Option<f64>,
}

/// Bytes throughout. `used` is `total - available`, sampled over the window;
/// everything else is the newest sample.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct MemoryStats {
    pub total: u64,
    pub used: BytesGauge,
    /// The kernel's estimate of what can be allocated without swapping. It
    /// does not count the reclaimable part of the ZFS ARC.
    pub available: u64,
    pub free: u64,
    /// The page cache, `shmem` included.
    pub cached: u64,
    pub shmem: u64,
    /// Memory locked with `mlock`.
    pub mlocked: u64,
    pub swap_total: u64,
    pub swap_used: BytesGauge,
    /// `null` on a node without ZFS.
    #[serde(default)]
    pub zfs_arc: Option<ArcStats>,
}

/// The ZFS cache. It counts as used memory, and shrinks towards `min` when
/// programs need the memory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ArcStats {
    pub size: u64,
    pub min: u64,
    pub max: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum GpuVendor {
    Amd,
    Nvidia,
    Intel,
}

/// One GPU. A field its driver does not report is `null`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct GpuStats {
    /// The PCI address, e.g. `0000:03:00.0`.
    pub id: String,
    pub vendor: GpuVendor,
    #[serde(default)]
    pub name: Option<String>,
    /// The PCI device id, e.g. `0x7551`.
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub vram_total: Option<u64>,
    #[serde(default)]
    pub vram_used: Option<BytesGauge>,
    /// AMD: the system memory the GPU may map.
    #[serde(default)]
    pub gtt_total: Option<u64>,
    /// AMD: the system memory the GPU maps now. On a discrete card this is
    /// what spilled out of VRAM; on an APU it is where models live.
    #[serde(default)]
    pub gtt_used: Option<BytesGauge>,
    #[serde(default)]
    pub busy_percent: Option<PercentGauge>,
    /// How busy the memory controller is, not how full the memory is.
    #[serde(default)]
    pub memory_busy_percent: Option<PercentGauge>,
    #[serde(default)]
    pub power_watts: Option<f64>,
    #[serde(default)]
    pub temperature_c: Option<f64>,
    #[serde(default)]
    pub memory_temperature_c: Option<f64>,
    #[serde(default)]
    pub core_clock_mhz: Option<u64>,
    #[serde(default)]
    pub memory_clock_mhz: Option<u64>,
}

impl GpuStats {
    /// A GPU of which only its identity is known.
    pub fn new(id: String, vendor: GpuVendor) -> Self {
        Self {
            id,
            vendor,
            name: None,
            device_id: None,
            vram_total: None,
            vram_used: None,
            gtt_total: None,
            gtt_used: None,
            busy_percent: None,
            memory_busy_percent: None,
            power_watts: None,
            temperature_c: None,
            memory_temperature_c: None,
            core_clock_mhz: None,
            memory_clock_mhz: None,
        }
    }
}

/// The processes that hold the most, read once at the end of the window.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ProcessStats {
    /// By resident memory, largest first.
    pub by_memory: Vec<ProcessRow>,
    /// By GPU memory (VRAM and GTT, over all GPUs), largest first. Only
    /// processes that hold some. Processes that share a GPU context (a
    /// server and its forks) each show all of it, so rows do not add up.
    pub by_gpu_memory: Vec<ProcessRow>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ProcessRow {
    pub pid: u32,
    /// The kernel's short name (at most 15 bytes). The command line is never
    /// reported: it can carry secrets.
    pub name: String,
    /// The container it runs in; `null` for a host process, or one whose
    /// container docker does not list.
    #[serde(default)]
    pub container: Option<String>,
    /// Resident memory: `anon + file + shmem`.
    pub rss: u64,
    /// Allocated memory: heap, and buffers such as a KV cache in RAM.
    pub rss_anon: u64,
    /// Mapped files: memory-mapped model weights.
    pub rss_file: u64,
    pub rss_shmem: u64,
    pub locked: u64,
    pub swap: u64,
    /// The GPUs it holds memory on.
    pub gpus: Vec<ProcessGpu>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ProcessGpu {
    /// The [`GpuStats::id`].
    pub gpu: String,
    pub vram: u64,
    /// AMD only.
    #[serde(default)]
    pub gtt: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_window_and_the_list_length_are_bounded() {
        let parse = |w: i64, t: i64| {
            serde_json::from_value::<SystemStatsParams>(
                json!({"role": "admin", "window_seconds": w, "top": t}),
            )
        };
        assert!(parse(1, 0).is_ok());
        assert!(parse(30, 50).is_ok());
        for (w, t) in [(0, 5), (31, 5), (-1, 5), (5, 51), (5, -1)] {
            assert!(parse(w, t).is_err(), "{w} {t}");
        }
        assert_eq!(
            WindowSeconds::new(31).unwrap_err().to_string(),
            "window_seconds must be between 1 and 30, not 31"
        );
        assert_eq!(WindowSeconds::default().get(), WINDOW_SECONDS_DEFAULT);
        assert_eq!(TopCount::default().get(), TOP_DEFAULT);
    }

    #[test]
    fn a_request_without_a_role_is_refused() {
        assert!(
            serde_json::from_value::<SystemStatsParams>(json!({"window_seconds": 1, "top": 1}))
                .is_err()
        );
    }

    #[test]
    fn a_result_with_an_unknown_member_still_decodes() {
        let mut v = serde_json::to_value(SystemStatsResult::default()).unwrap();
        v["later"] = json!(1);
        assert_eq!(
            serde_json::from_value::<SystemStatsResult>(v).unwrap(),
            SystemStatsResult::default()
        );
    }
}
