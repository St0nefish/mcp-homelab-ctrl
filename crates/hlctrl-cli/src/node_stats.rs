//! The table of `hlctrl node-stats`. A value the node could not read is `-`,
//! never `0`. Every string the node reported is escaped to one line here, so
//! a process name cannot forge a row.

use std::fmt::Write as _;

use serde_json::Value;

use hlctrl_core::display_escape::escape_line;
use hlctrl_core::kube::NodeStats;
use hlctrl_core::priv_client::proto::system_ops::{
    BytesGauge, GpuStats, PercentGauge, ProcessRow, SystemStatsResult,
};

use crate::human_bytes;

/// Append the table for `v`, the command's JSON result.
pub(crate) fn format(out: &mut String, v: &Value) {
    let all: NodeStats = match serde_json::from_value(v.clone()) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(out, "render error: {}", escape_line(&e.to_string()));
            return;
        }
    };
    let stats = &all.system;
    let node = v.get("node").and_then(Value::as_str).unwrap_or("-");
    let _ = writeln!(
        out,
        "{}: {} samples over {:.1}s",
        escape_line(node),
        stats.samples,
        stats.window_ms as f64 / 1000.0
    );
    write_host(out, stats);
    write_gpus(out, &stats.gpus);
    if let Some(p) = &stats.processes {
        write_processes(out, "by memory", &p.by_memory);
        write_processes(out, "by GPU memory", &p.by_gpu_memory);
    }
    if let Some(containers) = &all.kubernetes {
        out.push_str("\nk3s containers\n");
        for c in containers {
            let name = format!("{}/{}/{}", c.namespace, c.pod, c.container);
            let cpu = c.cpu_millicores.map_or("-".into(), |m| format!("{m}m"));
            let memory = c.memory_bytes.map_or("-".into(), human_bytes);
            let _ = writeln!(out, "  {cpu:>8} {memory:>10}  {}", escape_line(&name));
        }
    }
    if let Some(e) = &all.kubernetes_error {
        let _ = writeln!(out, "\nk3s: {}", escape_line(e));
    }
    if !stats.unavailable.is_empty() {
        out.push_str("\nunavailable:\n");
        for u in &stats.unavailable {
            let _ = writeln!(
                out,
                "  {}: {}",
                escape_line(&u.what),
                escape_line(&u.reason)
            );
        }
    }
}

fn write_host(out: &mut String, stats: &SystemStatsResult) {
    let cpu = &stats.cpu;
    let load = opt(cpu.load, |[a, b, c]| format!("{a:.2} {b:.2} {c:.2}"));
    let _ = writeln!(
        out,
        "cpu     {} busy (peak {}), iowait {}, {} threads, load {load}, temp {}",
        percent(cpu.busy_percent.avg),
        percent(cpu.busy_percent.peak),
        percent(cpu.iowait_percent.avg),
        cpu.threads,
        celsius(cpu.temperature_c),
    );
    let m = &stats.memory;
    let _ = writeln!(
        out,
        "memory  {} / {} used (peak {}), {} available, {} cached, {} shmem, {} locked",
        human_bytes(m.used.last),
        human_bytes(m.total),
        human_bytes(m.used.peak),
        human_bytes(m.available),
        human_bytes(m.cached),
        human_bytes(m.shmem),
        human_bytes(m.mlocked),
    );
    let arc = opt(m.zfs_arc, |a| {
        format!(
            "{} (min {}, max {}), counted as used, reclaimable",
            human_bytes(a.size),
            human_bytes(a.min),
            human_bytes(a.max)
        )
    });
    let _ = writeln!(out, "zfs arc {arc}");
    let _ = writeln!(
        out,
        "swap    {} / {} used (peak {})",
        human_bytes(m.swap_used.last),
        human_bytes(m.swap_total),
        human_bytes(m.swap_used.peak),
    );
}

fn write_gpus(out: &mut String, gpus: &[GpuStats]) {
    out.push('\n');
    if gpus.is_empty() {
        out.push_str("(no GPUs found)\n");
        return;
    }
    let mut rows = vec![
        [
            "GPU",
            "NAME",
            "VRAM",
            "VRAM PEAK",
            "GTT",
            "GTT PEAK",
            "BUSY",
            "BUSY PEAK",
            "POWER",
            "TEMP",
        ]
        .map(String::from)
        .to_vec(),
    ];
    for g in gpus {
        let peak = |b: Option<BytesGauge>| opt(b, |b| human_bytes(b.peak));
        let busy = |f: fn(PercentGauge) -> f64| opt(g.busy_percent, |b| percent(f(b)));
        rows.push(vec![
            escape_line(&g.id).into_owned(),
            opt(g.name.as_deref(), |n| escape_line(n).into_owned()),
            used_of(g.vram_used, g.vram_total),
            peak(g.vram_used),
            used_of(g.gtt_used, g.gtt_total),
            peak(g.gtt_used),
            busy(|b| b.avg),
            busy(|b| b.peak),
            opt(g.power_watts, |w| format!("{w:.0}W")),
            celsius(g.temperature_c),
        ]);
    }
    write_columns(out, &rows);
}

fn write_processes(out: &mut String, title: &str, procs: &[ProcessRow]) {
    let _ = writeln!(out, "\nprocesses {title}:");
    if procs.is_empty() {
        out.push_str("  (none)\n");
        return;
    }
    let mut rows = vec![
        [
            "PID",
            "NAME",
            "CONTAINER",
            "RSS",
            "ANON",
            "FILE",
            "SHMEM",
            "LOCKED",
            "SWAP",
            "VRAM",
            "GTT",
        ]
        .map(String::from)
        .to_vec(),
    ];
    for p in procs {
        // Summed over the GPUs; `-` when it holds none, or none reports it.
        let vram = p.gpus.iter().map(|g| g.vram).reduce(|a, b| a + b);
        let gtt = p.gpus.iter().filter_map(|g| g.gtt).reduce(|a, b| a + b);
        rows.push(vec![
            p.pid.to_string(),
            escape_line(&p.name).into_owned(),
            opt(p.container.as_deref(), |c| escape_line(c).into_owned()),
            human_bytes(p.rss),
            human_bytes(p.rss_anon),
            human_bytes(p.rss_file),
            human_bytes(p.rss_shmem),
            human_bytes(p.locked),
            human_bytes(p.swap),
            opt(vram, human_bytes),
            opt(gtt, human_bytes),
        ]);
    }
    write_columns(out, &rows);
}

/// `rows` in columns as wide as their widest cell.
fn write_columns(out: &mut String, rows: &[Vec<String>]) {
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let width = |i: usize| {
        rows.iter()
            .filter_map(|r| r.get(i))
            .map(|c| c.chars().count())
            .max()
            .unwrap_or(0)
    };
    let widths: Vec<usize> = (0..columns).map(width).collect();
    for row in rows {
        let mut line = String::new();
        for (cell, &w) in row.iter().zip(&widths) {
            let _ = write!(line, "  {cell:<w$}");
        }
        let _ = writeln!(out, "{}", line.trim_end());
    }
}

/// `f` of a value the node could read, else `-`.
fn opt<T>(v: Option<T>, f: impl FnOnce(T) -> String) -> String {
    v.map_or_else(|| "-".to_string(), f)
}

fn used_of(used: Option<BytesGauge>, total: Option<u64>) -> String {
    if used.is_none() && total.is_none() {
        return "-".to_string();
    }
    format!(
        "{} / {}",
        opt(used, |u| human_bytes(u.last)),
        opt(total, human_bytes)
    )
}

fn percent(p: f64) -> String {
    format!("{p:.1}%")
}

fn celsius(t: Option<f64>) -> String {
    opt(t, |t| format!("{t:.0}C"))
}

#[cfg(test)]
mod tests {
    use hlctrl_core::priv_client::proto::system_ops::{
        ArcStats, GpuVendor, ProcessGpu, ProcessStats, Unavailable,
    };

    use super::*;

    const GIB: u64 = 1 << 30;

    fn render(stats: &SystemStatsResult) -> String {
        let mut v = serde_json::to_value(stats).unwrap();
        v["node"] = serde_json::json!("box4");
        crate::format_table_value(&v)
    }

    fn line<'a>(table: &'a str, start: &str) -> &'a str {
        table
            .lines()
            .find(|l| l.trim_start().starts_with(start))
            .unwrap_or_else(|| panic!("no line {start}: {table}"))
    }

    #[test]
    fn the_table_shows_memory_gpus_and_processes_in_human_units() {
        let mut stats = SystemStatsResult {
            samples: 4,
            window_ms: 1000,
            ..Default::default()
        };
        stats.memory.total = 64 * GIB;
        stats.memory.used.last = 20 * GIB;
        stats.memory.zfs_arc = Some(ArcStats {
            size: 8 * GIB,
            min: GIB,
            max: 16 * GIB,
        });
        let mut gpu = GpuStats::new("0000:03:00.0".into(), GpuVendor::Amd);
        gpu.vram_total = Some(32 * GIB);
        gpu.vram_used = Some(BytesGauge {
            last: 24 * GIB,
            avg: 24 * GIB,
            peak: 30 * GIB,
        });
        gpu.power_watts = Some(211.6);
        stats.gpus = vec![gpu, GpuStats::new("0000:04:00.0".into(), GpuVendor::Intel)];
        let row = ProcessRow {
            pid: 42,
            name: "llama-server".into(),
            container: Some("llm-1".into()),
            rss: 3 * GIB,
            gpus: vec![ProcessGpu {
                gpu: "0000:03:00.0".into(),
                vram: 23 * GIB,
                gtt: None,
            }],
            ..Default::default()
        };
        stats.processes = Some(ProcessStats {
            by_memory: vec![row],
            by_gpu_memory: vec![],
        });
        let t = render(&stats);
        assert!(line(&t, "memory").contains("20.0G / 64.0G used"), "{t}");
        assert!(line(&t, "zfs arc").contains("8.00G"), "{t}");
        let amd = line(&t, "0000:03:00.0");
        for cell in ["24.0G / 32.0G", "30.0G", "212W"] {
            assert!(amd.contains(cell), "{cell}: {t}");
        }
        // Nothing but its address is known: every other cell is a dash.
        let unknown: Vec<_> = line(&t, "0000:04:00.0").split_whitespace().collect();
        assert_eq!(unknown[1..], ["-"; 9], "{t}");
        let p: Vec<_> = line(&t, "42").split_whitespace().collect();
        assert_eq!(p[..4], ["42", "llama-server", "llm-1", "3.00G"], "{t}");
        assert_eq!(p[9..], ["23.0G", "-"], "{t}");
        assert!(t.contains("processes by GPU memory:\n  (none)"), "{t}");
    }

    #[test]
    fn unread_values_are_dashes_and_the_reasons_are_listed() {
        let t = render(&SystemStatsResult {
            unavailable: vec![Unavailable {
                what: "nvidia".into(),
                reason: "nvidia-smi timed out".into(),
            }],
            ..Default::default()
        });
        assert_eq!(line(&t, "zfs arc"), "zfs arc -", "{t}");
        assert!(line(&t, "cpu").ends_with("load -, temp -"), "{t}");
        assert!(t.contains("(no GPUs found)"), "{t}");
        assert!(!t.contains("processes"), "{t}");
        assert!(
            t.contains("unavailable:\n  nvidia: nvidia-smi timed out"),
            "{t}"
        );
    }

    #[test]
    fn node_text_is_escaped_and_cannot_add_a_line() {
        let evil = "x\u{1b}[31m\nforged";
        let mut gpu = GpuStats::new(evil.into(), GpuVendor::Nvidia);
        gpu.name = Some(evil.into());
        let row = ProcessRow {
            name: evil.into(),
            container: Some(evil.into()),
            ..Default::default()
        };
        let t = render(&SystemStatsResult {
            gpus: vec![gpu],
            processes: Some(ProcessStats {
                by_memory: vec![row.clone()],
                by_gpu_memory: vec![row],
            }),
            unavailable: vec![Unavailable {
                what: evil.into(),
                reason: evil.into(),
            }],
            ..Default::default()
        });
        assert!(!t.chars().any(|c| c.is_control() && c != '\n'), "{t:?}");
        assert!(!t.lines().any(|l| l.starts_with("forged")), "{t}");
        assert_eq!(t.matches("\\u{1b}[31m").count(), 8, "{t}");
    }
}
