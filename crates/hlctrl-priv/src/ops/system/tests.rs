//! `system.stats` over fixture `/proc` and `/sys` trees and a fake
//! `nvidia-smi` and `docker`.
#![allow(clippy::disallowed_methods)] // fixtures are built with std::fs

use std::collections::BTreeMap;

use super::*;
use crate::exec::Program;
use crate::exec::testing::write_script;
use crate::proto::ops::Platform;
use crate::proto::system_ops::{ArcStats, GpuVendor};

const CID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const AMD: &str = "sys/bus/pci/devices/0000:03:00.0";
const GIB: u64 = 1024 * 1024 * 1024;

const STAT: &str = "cpu  100 0 50 800 50 0 0 0 0 0\n\
    cpu0 50 0 25 400 25 0 0 0 0 0\n\
    cpu1 50 0 25 400 25 0 0 0 0 0\n\
    intr 1 2 3\n";
const MEMINFO: &str = "MemTotal:       1000 kB\nMemFree:         200 kB\n\
    MemAvailable:    400 kB\nCached:          150 kB\nMlocked:          10 kB\n\
    SwapTotal:       100 kB\nSwapFree:         70 kB\nShmem:            20 kB\n\
    HugePages_Total:       0\n";

/// `docker ps` as the helper's template prints one container.
fn docker_row() -> String {
    serde_json::json!({
        "id": CID, "names": "radiance", "state": "running", "status": "Up 1 hour",
        "image": "radiance:latest", "ports": "", "project": "radiance",
        "service": "radiance", "working_dir": "", "config_files": "",
        "created": "2026-01-01 00:00:00 +0000 UTC",
    })
    .to_string()
}

struct Fx {
    dir: tempfile::TempDir,
    programs: Vec<(Program, String)>,
}

impl Fx {
    /// A node with CPU and memory, and nothing else.
    fn new() -> Self {
        let fx = Self {
            dir: tempfile::tempdir().unwrap(),
            programs: Vec::new(),
        };
        fx.put("proc/stat", STAT);
        fx.put("proc/meminfo", MEMINFO);
        fx.put("proc/loadavg", "0.50 1.25 2.00 1/234 5678\n");
        fx.put("sys/keep", "");
        fx
    }

    fn put(&self, rel: &str, body: &str) {
        let p = self.dir.path().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    fn pci(&self, address: &str, vendor: &str, class: &str) {
        let d = format!("sys/bus/pci/devices/{address}");
        self.put(&format!("{d}/vendor"), &format!("{vendor}\n"));
        self.put(&format!("{d}/class"), &format!("{class}\n"));
        self.put(&format!("{d}/device"), "0x7551\n");
    }

    fn amd(&self) {
        self.pci("0000:03:00.0", "0x1002", "0x030000");
        for (name, v) in [
            ("mem_info_vram_total", 32 * GIB),
            ("mem_info_vram_used", 20 * GIB),
            ("mem_info_gtt_total", 128 * GIB),
            ("mem_info_gtt_used", GIB),
            ("gpu_busy_percent", 87),
            ("hwmon/hwmon3/power1_average", 212_345_678),
            ("hwmon/hwmon3/temp1_input", 45_000),
            ("hwmon/hwmon3/temp3_input", 70_500),
            ("hwmon/hwmon3/freq1_input", 2_350_000_000),
        ] {
            self.put(&format!("{AMD}/{name}"), &format!("{v}\n"));
        }
        self.put(&format!("{AMD}/hwmon/hwmon3/temp1_label"), "edge\n");
        self.put(&format!("{AMD}/hwmon/hwmon3/temp3_label"), "mem\n");
    }

    fn process(&self, pid: u32, name: &str, rss_kb: u64) {
        self.put(
            &format!("proc/{pid}/status"),
            &format!(
                "Name:\t{name}\nPid:\t{pid}\nVmLck:\t       4 kB\nVmRSS:\t{rss_kb} kB\n\
                 RssAnon:\t{rss_kb} kB\nRssFile:\t       0 kB\nRssShmem:\t       0 kB\n\
                 VmSwap:\t       8 kB\n"
            ),
        );
        std::fs::create_dir_all(self.dir.path().join(format!("proc/{pid}/fd"))).unwrap();
        self.put(
            &format!("proc/{pid}/cgroup"),
            "0::/system.slice/x.service\n",
        );
    }

    fn drm_fd(&self, pid: u32, fd: u32, info: &str) {
        std::os::unix::fs::symlink(
            "/dev/dri/renderD128",
            self.dir.path().join(format!("proc/{pid}/fd/{fd}")),
        )
        .unwrap();
        self.put(&format!("proc/{pid}/fdinfo/{fd}"), info);
    }

    fn program(&mut self, p: Program, body: &str) {
        let path = self.dir.path().join(format!("{p}.sh"));
        write_script(&path, body);
        self.programs.push((p, path.to_str().unwrap().to_string()));
    }

    fn env(&self) -> SystemEnv {
        let at = |s: &str| self.dir.path().join(s).to_str().unwrap().to_string();
        let programs: Vec<(Program, &str)> = self
            .programs
            .iter()
            .map(|(p, s)| (*p, s.as_str()))
            .collect();
        SystemEnv {
            programs: Arc::new(Programs::for_tests(Platform::Debian, &programs)),
            proc_base: at("proc"),
            sys_base: at("sys"),
            sample_every: Duration::from_millis(5),
            nvidia_every: Duration::from_millis(5),
        }
    }

    fn run_as(&self, caller: CallerKind) -> SystemStatsResult {
        stats(
            &self.env(),
            Duration::from_millis(12),
            TopCount::default(),
            caller,
        )
        .unwrap()
    }

    fn run(&self) -> SystemStatsResult {
        self.run_as(CallerKind::Admin)
    }
}

fn whats(r: &SystemStatsResult) -> Vec<&str> {
    r.unavailable.iter().map(|u| u.what.as_str()).collect()
}

// -- CPU and memory ---------------------------------------------------------

#[test]
fn a_node_with_no_gpu_and_no_zfs_answers_cpu_and_memory() {
    let r = Fx::new().run();
    assert_eq!(r.cpu.threads, 2);
    assert_eq!(r.cpu.load, Some([0.5, 1.25, 2.0]));
    assert_eq!(r.memory.total, 1000 * 1024);
    assert_eq!(r.memory.used.peak, 600 * 1024);
    assert_eq!(r.memory.available, 400 * 1024);
    assert_eq!(r.memory.shmem, 20 * 1024);
    assert_eq!(r.memory.mlocked, 10 * 1024);
    assert_eq!(r.memory.swap_used.last, 30 * 1024);
    assert_eq!(r.memory.zfs_arc, None);
    assert_eq!(r.cpu.temperature_c, None);
    assert!(r.gpus.is_empty());
    assert!(r.samples >= 2);
    assert_eq!(r.unavailable, []);
}

#[test]
fn cpu_percent_is_the_change_between_two_samples() {
    let a = host::parse_stat(STAT).unwrap();
    // 100 more jiffies: 60 user, 10 iowait, 30 idle; guest time (the ninth
    // field) is already in user.
    let b = host::parse_stat("cpu  160 0 50 830 60 0 0 0 60 0\n").unwrap();
    let (busy, iowait) = b.all.since(&a.all).unwrap();
    assert!((busy - 60.0).abs() < 1e-9, "{busy}");
    assert!((iowait - 10.0).abs() < 1e-9, "{iowait}");
    // No time passed: no figure, not zero percent.
    assert_eq!(a.all.since(&a.all), None);
}

#[test]
fn a_cpu_that_is_not_numbered_from_zero_keeps_its_own_line() {
    let s = host::parse_stat("cpu  1 1 1 1 1\ncpu0 1 1 1 1 1\ncpu3 2 2 2 2 2\n").unwrap();
    assert_eq!(s.each.iter().map(|(n, _)| *n).collect::<Vec<_>>(), [0, 3]);
    assert!(host::parse_stat("intr 1\n").is_none());
}

#[test]
fn meminfo_without_a_total_does_not_pass_as_zero() {
    assert!(host::parse_meminfo("MemFree: 5 kB\n").is_none());
    let fx = Fx::new();
    fx.put("proc/meminfo", "MemFree: 5 kB\n");
    let e = stats(
        &fx.env(),
        Duration::from_millis(1),
        TopCount::default(),
        CallerKind::Admin,
    )
    .unwrap_err();
    assert!(e.message.contains("/proc/meminfo"), "{}", e.message);
}

#[test]
fn the_arc_and_the_cpu_temperature_are_read_where_they_exist() {
    let fx = Fx::new();
    fx.put(
        "proc/spl/kstat/zfs/arcstats",
        "13 1 0x01 147 39984 1 2\nname type data\nsize 4 900\nc 4 950\nc_min 4 100\nc_max 4 1000\n",
    );
    fx.put("sys/class/hwmon/hwmon0/name", "nvme\n");
    fx.put("sys/class/hwmon/hwmon0/temp1_input", "90000\n");
    fx.put("sys/class/hwmon/hwmon1/name", "k10temp\n");
    fx.put("sys/class/hwmon/hwmon1/temp1_input", "61250\n");
    let r = fx.run();
    assert_eq!(
        r.memory.zfs_arc,
        Some(ArcStats {
            size: 900,
            min: 100,
            max: 1000
        })
    );
    assert_eq!(r.cpu.temperature_c, Some(61.3));
}

#[test]
fn a_gauge_keeps_the_last_the_average_and_the_peak() {
    let mut b = BytesSeries::default();
    assert_eq!(b.gauge(), None);
    [10, 40, 10].into_iter().for_each(|v| b.push(v));
    assert_eq!(
        b.gauge(),
        Some(BytesGauge {
            last: 10,
            avg: 20,
            peak: 40
        })
    );
    let mut p = PercentSeries::default();
    [0.0, 100.0, 33.333].into_iter().for_each(|v| p.push(v));
    assert_eq!(
        p.gauge(),
        Some(PercentGauge {
            last: 33.3,
            avg: 44.4,
            peak: 100.0
        })
    );
}

// -- GPUs -------------------------------------------------------------------

#[test]
fn an_amd_gpu_reports_vram_gtt_and_sensors() {
    let fx = Fx::new();
    fx.amd();
    let r = fx.run();
    let [g] = &r.gpus[..] else { panic!("{r:?}") };
    assert_eq!((g.id.as_str(), g.vendor), ("0000:03:00.0", GpuVendor::Amd));
    assert_eq!(g.device_id.as_deref(), Some("0x7551"));
    assert_eq!(g.vram_total, Some(32 * GIB));
    assert_eq!(g.vram_used.unwrap().peak, 20 * GIB);
    assert_eq!(g.gtt_total, Some(128 * GIB));
    assert_eq!(g.gtt_used.unwrap().last, GIB);
    assert_eq!(g.busy_percent.unwrap().avg, 87.0);
    assert_eq!(g.power_watts, Some(212.3));
    assert_eq!(g.temperature_c, Some(45.0));
    assert_eq!(g.memory_temperature_c, Some(70.5));
    assert_eq!(g.core_clock_mhz, Some(2350));
    // Not published by this card: unknown, not zero.
    assert_eq!(g.memory_busy_percent, None);
    assert_eq!(g.memory_clock_mhz, None);
    assert_eq!(g.name, None);
}

#[test]
fn only_gpus_of_known_vendors_are_listed_in_address_order() {
    let fx = Fx::new();
    fx.pci("0000:41:00.0", "0x1002", "0x038000");
    fx.pci("0000:03:00.0", "0x8086", "0x030000");
    fx.pci("0000:04:00.0", "0x1a03", "0x030000"); // a BMC's VGA
    fx.pci("0000:41:00.1", "0x1002", "0x040300"); // the card's audio
    fx.pci("0000:81:00.0", "0x1002", "0x120000"); // no display
    fx.pci("0000:00:0b.0", "0x8086", "0x120000"); // an NPU
    let r = fx.run();
    let ids: Vec<_> = r.gpus.iter().map(|g| (g.id.as_str(), g.vendor)).collect();
    assert_eq!(
        ids,
        [
            ("0000:03:00.0", GpuVendor::Intel),
            ("0000:41:00.0", GpuVendor::Amd),
            ("0000:81:00.0", GpuVendor::Amd)
        ]
    );
}

#[test]
fn an_nvidia_gpu_reports_through_nvidia_smi() {
    let mut fx = Fx::new();
    fx.pci("0000:01:00.0", "0x10de", "0x030000");
    fx.process(42, "llama-server", 5000);
    fx.program(
        Program::NvidiaSmi,
        "#!/bin/sh\ncase \"$1\" in\n\
         --query-gpu=*) echo '00000000:01:00.0, NVIDIA GeForce RTX 3080 Ti, 12288, 9000, 55, [N/A], 201.55, 63, 1800, 9501' ;;\n\
         --query-compute-apps=*) echo '00000000:01:00.0, 42, 8000' ;;\nesac\n",
    );
    let r = fx.run();
    let [g] = &r.gpus[..] else { panic!("{r:?}") };
    assert_eq!(g.id, "0000:01:00.0");
    assert_eq!(g.name.as_deref(), Some("NVIDIA GeForce RTX 3080 Ti"));
    assert_eq!(g.vram_total, Some(12 * GIB));
    assert_eq!(g.vram_used.unwrap().last, 9000 * 1024 * 1024);
    assert_eq!(g.busy_percent.unwrap().peak, 55.0);
    assert_eq!(g.memory_busy_percent, None);
    assert_eq!(g.power_watts, Some(201.6));
    assert_eq!(g.gtt_used, None);
    let p = r.processes.unwrap();
    assert_eq!(p.by_gpu_memory.len(), 1);
    assert_eq!(p.by_gpu_memory[0].name, "llama-server");
    assert_eq!(p.by_gpu_memory[0].gpus[0].vram, 8000 * 1024 * 1024);
    assert_eq!(r.unavailable, []);
}

#[test]
fn a_missing_or_failing_nvidia_smi_costs_only_the_nvidia_figures() {
    let mut fx = Fx::new();
    fx.amd();
    fx.pci("0000:01:00.0", "0x10de", "0x030000");
    let r = fx.run();
    assert_eq!(whats(&r), ["nvidia"]);
    assert_eq!(r.gpus[0].vram_used, None);
    assert_eq!(r.gpus[1].vram_used.unwrap().last, 20 * GIB);

    fx.program(
        Program::NvidiaSmi,
        "#!/bin/sh\necho 'no driver' >&2\nexit 9\n",
    );
    let r = fx.run();
    assert_eq!(whats(&r), ["nvidia"]);
    assert!(r.memory.total > 0);
}

#[test]
fn a_query_that_fails_midway_is_reported_and_tried_again() {
    let mut fx = Fx::new();
    fx.pci("0000:01:00.0", "0x10de", "0x030000");
    let n = fx.dir.path().join("n");
    fx.program(
        Program::NvidiaSmi,
        &format!(
            "#!/bin/sh\necho x >> '{n}'\ncase $(wc -l < '{n}') in\n2) exit 9 ;;\n\
             1) echo '00000000:01:00.0, T, 100, 10, 0, 0, 1, 1, 1, 1' ;;\n\
             *) echo '00000000:01:00.0, T, 100, 90, 0, 0, 1, 1, 1, 1' ;;\nesac\n",
            n = n.display()
        ),
    );
    let started = Instant::now();
    // Long enough for a third query on a loaded machine.
    let s = nvidia::sample(
        &fx.env().programs,
        Duration::from_millis(5),
        started + Duration::from_millis(400),
    )
    .unwrap();
    assert!(s.missed.unwrap().contains("1 of "));
    let mut gpus = Vec::new();
    nvidia::merge(&mut gpus, s.rows);
    assert_eq!(gpus[0].vram_used.unwrap().peak, 90 * 1024 * 1024);
}

#[test]
fn the_last_wait_is_never_a_sliver() {
    let ms = Duration::from_millis;
    assert_eq!(next_sleep(ms(1000), ms(250)), ms(250));
    assert_eq!(next_sleep(ms(375), ms(250)), ms(250));
    assert_eq!(next_sleep(ms(262), ms(250)), ms(262));
    assert_eq!(next_sleep(ms(3), ms(250)), ms(3));
}

#[test]
fn nvidia_smi_is_not_run_on_a_node_without_an_nvidia_gpu() {
    let mut fx = Fx::new();
    fx.amd();
    let ran = fx.dir.path().join("ran");
    fx.program(
        Program::NvidiaSmi,
        &format!("#!/bin/sh\ntouch '{}'\n", ran.display()),
    );
    assert_eq!(fx.run().unavailable, []);
    assert!(!ran.exists());
}

#[test]
fn nvidia_rows_parse_strictly_and_unknown_values_stay_unknown() {
    let mut rows = BTreeMap::new();
    assert!(nvidia::parse_gpu("No devices were found\n", &mut rows).is_err());
    assert_eq!(
        nvidia::parse_apps("00000000:01:00.0, 7, [N/A]\n00000000:0A:00.0, 8, 1\n"),
        (vec![(8, "0000:0a:00.0".to_string(), 1024 * 1024)], 1)
    );
    assert_eq!(nvidia::pci_address("00010000:01:00.0"), "10000:01:00.0");
    assert_eq!(nvidia::pci_address("N/A"), "n/a");
}

// -- processes --------------------------------------------------------------

const FDINFO: &str = "pos:\t0\nflags:\t02100002\ndrm-driver:\tamdgpu\ndrm-client-id:\t9\n\
    drm-pdev:\t0000:03:00.0\ndrm-memory-vram:\t2048 KiB\ndrm-memory-gtt:\t1024 KiB\n";

#[test]
fn processes_are_ranked_by_ram_and_by_gpu_memory() {
    let fx = Fx::new();
    fx.amd();
    fx.process(10, "big", 9000);
    fx.process(11, "gpu", 100);
    // Two fds of one client count once.
    fx.drm_fd(11, 5, FDINFO);
    fx.drm_fd(11, 6, FDINFO);
    // A kernel thread has no VmRSS; a process that went away has no status.
    fx.put("proc/2/status", "Name:\tkthreadd\nPid:\t2\n");
    std::fs::create_dir_all(fx.dir.path().join("proc/12")).unwrap();
    let p = fx.run().processes.unwrap();
    let pids: Vec<u32> = p.by_memory.iter().map(|r| r.pid).collect();
    assert_eq!(pids, [10, 11]);
    assert_eq!(p.by_memory[0].rss, 9000 * 1024);
    assert_eq!(p.by_memory[0].locked, 4 * 1024);
    assert_eq!(p.by_memory[0].swap, 8 * 1024);
    assert_eq!(p.by_memory[0].container, None);
    let [g] = &p.by_gpu_memory[..] else {
        panic!("{p:?}")
    };
    assert_eq!(g.pid, 11);
    assert_eq!(g.gpus[0].gpu, "0000:03:00.0");
    assert_eq!(g.gpus[0].vram, 2 * 1024 * 1024);
    assert_eq!(g.gpus[0].gtt, Some(1024 * 1024));
}

#[test]
fn a_process_whose_name_is_not_utf8_is_still_listed() {
    let fx = Fx::new();
    std::fs::create_dir_all(fx.dir.path().join("proc/10")).unwrap();
    std::fs::write(
        fx.dir.path().join("proc/10/status"),
        b"Name:\tmod\xc3\nVmRSS:\t 40 kB\n",
    )
    .unwrap();
    let p = fx.run().processes.unwrap();
    assert_eq!(p.by_memory[0].name, "mod\u{fffd}");
    assert_eq!(p.by_memory[0].rss, 40 * 1024);
}

#[test]
fn rocm_and_drm_figures_of_one_process_are_not_added() {
    let fx = Fx::new();
    fx.amd();
    fx.process(11, "llama", 100);
    fx.drm_fd(11, 5, FDINFO);
    let nodes = "sys/class/kfd/kfd/topology/nodes";
    fx.put(&format!("{nodes}/0/gpu_id"), "0\n");
    fx.put(&format!("{nodes}/1/gpu_id"), "4711\n");
    fx.put(
        &format!("{nodes}/1/properties"),
        "simd_count 128\nlocation_id 768\ndomain 0\n",
    );
    fx.put("sys/class/kfd/kfd/proc/11/vram_4711", "5000000\n");
    let p = fx.run().processes.unwrap();
    assert_eq!(p.by_gpu_memory[0].gpus.len(), 1);
    assert_eq!(p.by_gpu_memory[0].gpus[0].vram, 5_000_000);
    assert_eq!(p.by_gpu_memory[0].gpus[0].gtt, Some(1024 * 1024));
}

/// On an APU amdkfd calls "VRAM" what fdinfo shows in GTT: one allocation,
/// which must not be reported in both places.
#[test]
fn memory_an_apu_placed_in_gtt_is_not_also_vram() {
    let drm = |vram, gtt| process::Held {
        vram,
        gtt: Some(gtt),
    };
    assert_eq!(drm(0, 40).with_kfd(40), drm(0, 40));
    assert_eq!(drm(30, 1).with_kfd(30), drm(30, 1));
    assert_eq!(drm(0, 1).with_kfd(30), drm(30, 1));
    assert_eq!(drm(5, 1).with_kfd(0), drm(5, 1));
}

#[test]
fn a_kfd_location_is_a_pci_address() {
    assert_eq!(
        process::kfd_pci_address("location_id 49665\ndomain 1\n").as_deref(),
        Some("0001:c2:00.1")
    );
    assert_eq!(process::kfd_pci_address("simd_count 1\n"), None);
}

#[test]
fn fdinfo_of_another_driver_or_without_keys_is_ignored() {
    assert_eq!(process::parse_fdinfo("pos:\t0\n"), None);
    assert_eq!(
        process::parse_fdinfo(&FDINFO.replace("amdgpu", "i915")),
        None
    );
    let both = format!("{FDINFO}drm-resident-vram:\t4 MiB\n");
    assert_eq!(
        process::parse_fdinfo(&both).unwrap().held.vram,
        4 * 1024 * 1024
    );
}

#[test]
fn a_process_is_given_its_containers_name() {
    let mut fx = Fx::new();
    fx.process(10, "llama", 9000);
    fx.put(
        "proc/10/cgroup",
        &format!("0::/system.slice/docker-{CID}.scope\n"),
    );
    // Without docker the row stands and the name is reported missing.
    let r = fx.run();
    assert_eq!(whats(&r), ["containers"]);
    assert_eq!(r.processes.unwrap().by_memory[0].container, None);

    let row = docker_row();
    fx.program(
        Program::Docker,
        &format!("#!/bin/sh\ncat <<'X'\n{row}\nX\n"),
    );
    let r = fx.run();
    assert_eq!(r.unavailable, []);
    assert_eq!(
        r.processes.unwrap().by_memory[0].container.as_deref(),
        Some("radiance")
    );
}

#[test]
fn the_outer_container_is_the_one_named() {
    let inner = CID.replace('0', "f");
    assert_eq!(
        process::container_id(&format!("0::/docker/{CID}/libpod-{inner}\n")),
        Some(CID)
    );
    assert_eq!(
        process::container_id("0::/user.slice/session-1.scope\n"),
        None
    );
}

#[test]
fn a_tenant_gets_the_totals_and_no_process() {
    let fx = Fx::new();
    fx.amd();
    fx.process(10, "someone-elses", 9000);
    let r = fx.run_as(CallerKind::Tenant);
    assert_eq!(r.processes, None);
    assert!(r.processes_withheld);
    assert_eq!(r.gpus[0].vram_used.unwrap().last, 20 * GIB);
    assert!(!serde_json::to_string(&r).unwrap().contains("someone"));
    assert!(!fx.run().processes_withheld);
}

#[test]
fn a_top_of_zero_looks_at_no_process() {
    let fx = Fx::new();
    fx.process(10, "x", 1);
    let r = stats(
        &fx.env(),
        Duration::from_millis(1),
        TopCount::new(0).unwrap(),
        CallerKind::Admin,
    )
    .unwrap();
    assert_eq!(r.processes, None);
    assert!(!r.processes_withheld);
}
