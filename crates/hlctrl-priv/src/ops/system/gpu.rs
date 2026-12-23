//! The node's GPUs by PCI address, and what amdgpu publishes in sysfs.
//!
//! GPUs are found on the PCI bus rather than under `/sys/class/drm`: an
//! NVIDIA card without kernel modesetting has no DRM node.

use super::{BytesSeries, PercentSeries, attr, missing, number, round1};
use crate::proto::system_ops::{GpuStats, GpuVendor, Unavailable};
use crate::zfs::procfs::ProcRoot;

const PCI_DEVICES: &str = "bus/pci/devices";
/// The most PCI devices looked at.
const PCI_MAX: usize = 4096;
const HWMON_MAX: usize = 16;

/// One GPU and its samples so far.
pub(super) struct Gpu {
    stats: GpuStats,
    /// Its sysfs directory, beneath `/sys`.
    dir: String,
    vram: BytesSeries,
    gtt: BytesSeries,
    busy: PercentSeries,
    memory_busy: PercentSeries,
}

/// Every AMD, NVIDIA and Intel GPU, by PCI address. A BMC's or a
/// VM's plain VGA device is no GPU anyone computes on, and is left out.
pub(super) fn discover(sys: &ProcRoot, unavailable: &mut Vec<Unavailable>) -> Vec<Gpu> {
    let list = match sys.list(PCI_DEVICES, PCI_MAX) {
        Ok(Some(l)) => l,
        Ok(None) => return Vec::new(),
        Err(e) => {
            unavailable.push(missing(
                "gpus",
                super::sysfs_reason(&format!("/sys/{PCI_DEVICES}"), &e),
            ));
            return Vec::new();
        }
    };
    let mut gpus: Vec<Gpu> = list
        .entries
        .into_iter()
        .filter_map(|e| identify(sys, e.name.ok()?))
        .collect();
    gpus.sort_by(|a, b| a.stats.id.cmp(&b.stats.id));
    gpus
}

fn identify(sys: &ProcRoot, id: String) -> Option<Gpu> {
    let dir = format!("{PCI_DEVICES}/{id}");
    let class = attr(sys, &format!("{dir}/class"))?;
    let vendor = match attr(sys, &format!("{dir}/vendor"))?.as_str() {
        "0x1002" => GpuVendor::Amd,
        "0x10de" => GpuVendor::Nvidia,
        "0x8086" => GpuVendor::Intel,
        _ => return None,
    };
    // Class 0x03: VGA, 3D and other display controllers. Class 0x12: compute
    // cards with no display; Intel's are NPUs, not GPUs.
    if !(class.starts_with("0x03") || class.starts_with("0x12") && vendor != GpuVendor::Intel) {
        return None;
    }
    let mut stats = GpuStats::new(id, vendor);
    stats.device_id = attr(sys, &format!("{dir}/device"));
    // amdgpu's `product_name`, which many cards leave empty.
    stats.name = attr(sys, &format!("{dir}/product_name")).filter(|n| !n.is_empty());
    Some(Gpu {
        stats,
        dir,
        vram: BytesSeries::default(),
        gtt: BytesSeries::default(),
        busy: PercentSeries::default(),
        memory_busy: PercentSeries::default(),
    })
}

impl Gpu {
    pub(super) fn is_nvidia(&self) -> bool {
        self.stats.vendor == GpuVendor::Nvidia
    }

    pub(super) fn sample(&mut self, sys: &ProcRoot) {
        if self.stats.vendor != GpuVendor::Amd {
            return;
        }
        let read = |name: &str| number(sys, &format!("{}/{name}", self.dir));
        if let Some(v) = read("mem_info_vram_used") {
            self.vram.push(v);
        }
        if let Some(v) = read("mem_info_gtt_used") {
            self.gtt.push(v);
        }
        if let Some(v) = read("gpu_busy_percent") {
            self.busy.push(v as f64);
        }
        if let Some(v) = read("mem_busy_percent") {
            self.memory_busy.push(v as f64);
        }
    }

    pub(super) fn finish(mut self, sys: Option<&ProcRoot>) -> GpuStats {
        self.stats.vram_used = self.vram.gauge();
        self.stats.gtt_used = self.gtt.gauge();
        self.stats.busy_percent = self.busy.gauge();
        self.stats.memory_busy_percent = self.memory_busy.gauge();
        if let (Some(sys), GpuVendor::Amd) = (sys, self.stats.vendor) {
            self.stats.vram_total = number(sys, &format!("{}/mem_info_vram_total", self.dir));
            self.stats.gtt_total = number(sys, &format!("{}/mem_info_gtt_total", self.dir));
            self.sensors(sys);
        }
        self.stats
    }

    /// Power, temperatures and clocks from the card's hwmon directory.
    fn sensors(&mut self, sys: &ProcRoot) {
        let base = format!("{}/hwmon", self.dir);
        let Some(hw) = sys.list(&base, HWMON_MAX).ok().flatten().and_then(|l| {
            l.entries
                .into_iter()
                .filter_map(|e| e.name.ok())
                .find(|n| n.starts_with("hwmon"))
        }) else {
            return;
        };
        let read = |name: &str| number(sys, &format!("{base}/{hw}/{name}"));
        // Microwatts; some GPUs and kernels report only the instant value.
        self.stats.power_watts = read("power1_average")
            .or_else(|| read("power1_input"))
            .map(|uw| round1(uw as f64 / 1e6));
        for n in 1..=3 {
            let celsius =
                || read(&format!("temp{n}_input")).map(|milli| round1(milli as f64 / 1000.0));
            match attr(sys, &format!("{base}/{hw}/temp{n}_label")).as_deref() {
                Some("edge") => self.stats.temperature_c = celsius(),
                Some("mem") => self.stats.memory_temperature_c = celsius(),
                _ => {}
            }
        }
        self.stats.core_clock_mhz = read("freq1_input").map(|hz| hz / 1_000_000);
        self.stats.memory_clock_mhz = read("freq2_input").map(|hz| hz / 1_000_000);
    }
}
