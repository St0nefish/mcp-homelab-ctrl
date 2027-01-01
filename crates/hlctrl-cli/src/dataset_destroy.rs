//! `hlctrl dataset-destroy`: preflight a ZFS dataset destroy, then (unless
//! `--dry-run`) perform it after the operator retypes the dataset name. A
//! name starting with `/` is a btrfs subvolume path, destroyed the same way
//! with the btrfs preflight ([`run_btrfs`]).
//!
//! This file is the CLI edge for the operation: it is where a typed
//! [`DestroyError`] / [`DestroyPreflight`] becomes text. Everything it calls
//! keeps its structure.

use std::fmt::Write as _;
use std::io::{IsTerminal, Write};
use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};

use hlctrl_core::HlError;
use hlctrl_core::changelog::ChangeRecord;
use hlctrl_core::config::Config;
use hlctrl_core::display_escape::{escape_line, escape_text};
use hlctrl_core::files::apply::{HolderTool, write_holder};
use hlctrl_core::fs::btrfs_mutate::{SubvolumeBlocker, SubvolumePreflight};
use hlctrl_core::fs::btrfs_target::{self, SubvolumePath};
use hlctrl_core::fs::destroy::{Blocker, DestroyError, DestroyOptions, DestroyPreflight, HoldRef};
use hlctrl_core::fs::observer::FsObserver;
use hlctrl_core::fs::path::DatasetName;
use hlctrl_core::fs::resolve;
use hlctrl_core::git::GitRepo;
use hlctrl_core::inventory::Inventory;
use hlctrl_core::line::strip_line_ending;
use hlctrl_core::priv_client::proto::btrfs_ops::BtrfsBlocker;
use hlctrl_core::ssh::SshRunner;

/// The remediations the operator asked for on the command line. Each applies
/// to everything the preflight reported of that kind. NFS client state needs
/// none: the destroy releases it itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct Remediations {
    /// Release every user hold the preflight lists.
    pub release_holds: bool,
    /// Go on although a process could not be inspected.
    pub accept_uninspected: bool,
}

/// What `hlctrl dataset-destroy` was asked to do.
pub struct Request<'a> {
    pub dataset: &'a str,
    pub node: Option<&'a str>,
    pub dry_run: bool,
    pub yes: bool,
    pub remediations: Remediations,
    pub json: bool,
    /// Why; held as the lock holder's reason and, after a destroy, recorded
    /// in the changelog.
    pub reason: Option<&'a str>,
    /// Whether the destroy's entry is written (`--changelog` /
    /// `--no-changelog`); the preflight, the lock and the confirmation are
    /// the same either way.
    pub changelog: hlctrl_core::changelog::EntryMode,
}

/// Turn the requested remediations into the options the destroy takes, naming
/// exactly what `pre` reported. The destroy re-verifies each against a fresh
/// preflight.
pub fn options_from_preflight(pre: &DestroyPreflight, r: Remediations) -> DestroyOptions {
    DestroyOptions {
        release_holds: if r.release_holds {
            pre.holds
                .iter()
                .map(|h| HoldRef {
                    snapshot: h.snapshot.clone(),
                    tag: h.tag.clone(),
                })
                .collect()
        } else {
            Vec::new()
        },
        accept_uninspected: r.accept_uninspected,
    }
}

/// Whether `typed` (one line of terminal input) is exactly the dataset name.
/// Only the line ending is removed: the answer is compared, not cleaned up.
pub fn confirmation_matches(typed: &str, dataset: &DatasetName) -> bool {
    strip_line_ending(typed) == dataset.to_string()
}

/// A human-readable preflight of `pre.dataset` on the inventory node `node`.
///
/// The names, paths and process names in it come from the node, so the text
/// is escaped for the terminal (`display_escape`).
pub fn render_preflight(pre: &DestroyPreflight, node: &str) -> String {
    escape_text(&render_preflight_raw(pre, node)).into_owned()
}

fn render_preflight_raw(pre: &DestroyPreflight, node: &str) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "Destroy preflight for {} on {node}", pre.dataset);
    let _ = writeln!(s, "\nDatasets ({}):", pre.datasets.len());
    for d in &pre.datasets {
        let _ = writeln!(
            s,
            "  {} [{}] mountpoint={} mounted={} sharenfs={}{}",
            d.name,
            d.kind,
            d.mountpoint,
            if d.mounted { "yes" } else { "no" },
            d.sharenfs,
            d.origin
                .as_deref()
                .map(|o| format!(" origin={o}"))
                .unwrap_or_default(),
        );
    }
    let _ = writeln!(s, "\nSnapshots ({}):", pre.snapshots.len());
    for sn in &pre.snapshots {
        let _ = writeln!(
            s,
            "  {} holds={} clones={}",
            sn.name,
            sn.userrefs,
            sn.clones.len()
        );
    }
    if !pre.holds.is_empty() {
        let _ = writeln!(s, "\nUser holds ({}):", pre.holds.len());
        for h in &pre.holds {
            let _ = writeln!(s, "  {} tag={:?} ({})", h.snapshot, h.tag, h.timestamp);
        }
    }
    if pre.dry_run.ok {
        // `zfs destroy -nv` prints no reclaim figure for filesystems alone.
        let reclaim = pre
            .dry_run
            .would_reclaim
            .as_deref()
            .map(|r| format!(", reclaim {r}"))
            .unwrap_or_default();
        let _ = writeln!(
            s,
            "\nDry run: would destroy {} object(s){reclaim}",
            pre.dry_run.would_destroy.len(),
        );
    } else {
        let _ = writeln!(
            s,
            "\nDry run failed: {}",
            pre.dry_run.error.as_deref().unwrap_or("unknown")
        );
    }
    if !pre.mounts.is_empty() {
        let _ = writeln!(s, "\nMounts ({}):", pre.mounts.len());
        for m in &pre.mounts {
            match &m.unit {
                Some(unit) => {
                    let _ = writeln!(s, "  {} on {} (unit {unit})", m.source, m.mount_point);
                }
                None => {
                    let _ = writeln!(s, "  {} on {}", m.source, m.mount_point);
                }
            }
        }
    }
    let _ = writeln!(
        s,
        "\nMount-holding processes: {}",
        pre.holders.holders.len()
    );
    if !pre.holders.overlays.is_empty() {
        let _ = writeln!(
            s,
            "\nOverlay mounts on the dataset ({}):",
            pre.holders.overlays.len()
        );
        for o in &pre.holders.overlays {
            let ns = if o.host_namespace {
                "host namespace".to_string()
            } else {
                format!("mount namespace {}", o.mnt_ns)
            };
            let dirs: Vec<String> = o
                .dirs
                .iter()
                .map(|d| format!("{}={}", d.option, d.path))
                .collect();
            let containers = if o.containers.is_empty() {
                String::new()
            } else {
                let names: Vec<&str> = o.containers.iter().map(|c| c.name.as_str()).collect();
                format!("; containers: {}", names.join(", "))
            };
            let _ = writeln!(
                s,
                "  {} ({ns}): {}{containers}",
                o.mount_point,
                dirs.join(", ")
            );
        }
    }
    if pre.blockers.is_empty() {
        let _ = writeln!(s, "\nBlockers: none");
    } else {
        let _ = writeln!(s, "\nBlockers ({}):", pre.blockers.len());
        for b in &pre.blockers {
            let _ = writeln!(s, "  - {b}");
        }
    }
    s
}

/// The preflight as JSON, with the inventory `node` it ran on.
fn preflight_json(pre: &DestroyPreflight, node: &str, unresolved: &[Blocker]) -> Value {
    let mut v = serde_json::to_value(pre).unwrap_or(Value::Null);
    if let Value::Object(m) = &mut v {
        m.insert("node".to_string(), json!(node));
        m.insert("unresolved".to_string(), json!(unresolved));
    }
    v
}

/// The k3s workloads that mount `paths` ([`hlctrl_core::kube::note_path_users`]).
async fn k3s_users(
    inv: &Inventory,
    cfg: &Config,
    runner: &dyn SshRunner,
    node: &str,
    paths: &[&str],
) -> Value {
    let mut out = json!({});
    let admin = hlctrl_core::kube::Scope::Admin;
    hlctrl_core::kube::note_path_users(runner, inv, cfg, &admin, node, paths, &mut out).await;
    out
}

fn with_k3s(mut body: Value, k3s: &Value) -> Value {
    if let (Value::Object(b), Value::Object(k)) = (&mut body, k3s) {
        b.extend(k.clone());
    }
    body
}

fn render_k3s(k3s: &Value) -> String {
    hlctrl_core::kube::path_users_lines(k3s)
        .iter()
        .map(|l| format!("{}\n", escape_line(l)))
        .collect()
}

/// The `--json` rendering of a failed destroy: the text of the error, the
/// steps completed before it, and — for a refusal over blockers — the blockers.
pub fn error_json(e: &DestroyError) -> Value {
    let mut v = json!({
        "error": e.to_string(),
        "completed_steps": e.completed(),
    });
    if !e.blockers().is_empty() {
        v["blockers"] = json!(e.blockers());
    }
    v
}

/// The destroy's step narration, on stderr: `--json` keeps stdout a single
/// document, and an interrupted run leaves a record of the steps it had
/// already taken.
struct StderrObserver;

impl FsObserver for StderrObserver {
    fn info(&self, message: &str) {
        eprintln!("{}", escape_line(message));
    }

    fn step(&self, message: &str) {
        eprintln!("==> {}", escape_line(message));
    }

    fn warn(&self, message: &str) {
        eprintln!("warning: {}", escape_line(message));
    }
}

/// Run the command. Returns `Ok(false)` for a `--dry-run` that found blockers
/// the requested remediations do not cover, on btrfs any blocker at all (the
/// caller exits non-zero), so the exit status says whether the same flags
/// without `--dry-run` would proceed.
pub async fn run(
    inv: &Inventory,
    cfg: &Config,
    runner: Arc<dyn SshRunner>,
    req: Request<'_>,
) -> Result<bool> {
    if btrfs_target::is_btrfs_name(req.dataset) {
        return run_btrfs(inv, cfg, runner, req).await;
    }
    let (name, mgr, node) = resolve::resolve_destroy_target(
        inv,
        &runner,
        &cfg.deploy_user,
        req.dataset,
        req.node,
        hlctrl_core::fs::capability::Capability::Datasets,
        crate::CLI_CALLER,
    )
    .await?;
    let mgr = mgr
        .with_observer(Arc::new(StderrObserver))
        .with_lock_holder(write_holder(HolderTool::Cli, "dataset_destroy", req.reason));
    let pre = mgr
        .dataset_destroy_preflight(&name)
        .await
        .map_err(HlError::from)?;
    let opts = options_from_preflight(&pre, req.remediations);
    let paths: Vec<&str> = pre.mounts.iter().map(|m| m.mount_point.as_str()).collect();
    let k3s = k3s_users(inv, cfg, runner.as_ref(), &node, &paths).await;

    if req.dry_run {
        let unresolved = pre.unresolved(&opts);
        if req.json {
            let body = with_k3s(preflight_json(&pre, &node, &unresolved), &k3s);
            println!("{}", serde_json::to_string_pretty(&body)?);
        } else {
            print!("{}{}", render_preflight(&pre, &node), render_k3s(&k3s));
            if unresolved.len() != pre.blockers.len() {
                println!(
                    "\nWith the requested remediations, {} of {} blocker(s) would remain.",
                    unresolved.len(),
                    pre.blockers.len()
                );
            }
        }
        return Ok(unresolved.is_empty());
    }

    // The report is context for the confirmation, so it goes to stderr in
    // `--json` mode and keeps stdout a single JSON document.
    if req.json {
        eprint!("{}{}", render_preflight(&pre, &node), render_k3s(&k3s));
    } else {
        print!("{}{}", render_preflight(&pre, &node), render_k3s(&k3s));
    }

    if !req.yes {
        if !std::io::stdin().is_terminal() {
            bail!("refusing to destroy {name} without --yes: stdin is not a terminal");
        }
        eprint!(
            "\nThis destroys {name} on {node} and everything under it. Type the dataset name to \
             confirm: "
        );
        std::io::stderr().flush()?;
        let mut typed = String::new();
        std::io::stdin().read_line(&mut typed)?;
        if !confirmation_matches(&typed, &name) {
            bail!("confirmation did not match {name}; nothing was destroyed");
        }
    }

    match mgr.destroy_dataset(&name, &opts).await {
        Ok(out) => {
            // The destroy already happened: a changelog failure is reported,
            // never a failed destroy.
            let changelog = hlctrl_core::changelog::log_change(
                cfg,
                &GitRepo::new(&cfg.state_root),
                &tokio::sync::RwLock::new(()),
                ChangeRecord {
                    area: "zfs",
                    op: "dataset.destroy",
                    node: &node,
                    subject: &out.dataset,
                },
                req.reason,
                req.changelog,
            )
            .await;
            if req.json {
                let mut v = serde_json::to_value(&out)?;
                if let Value::Object(m) = &mut v {
                    m.insert("node".to_string(), json!(node));
                    m.insert("changelog".to_string(), changelog);
                }
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                for step in &out.steps {
                    println!("{}", escape_line(&step.to_string()));
                }
                println!(
                    "Destroyed {} on {}.",
                    escape_line(&out.dataset.to_string()),
                    escape_line(&node)
                );
                if let Some(error) = changelog.get("error") {
                    eprintln!("warning: changelog entry not written: {error}");
                }
            }
            Ok(true)
        }
        Err(e) if req.json => {
            println!("{}", serde_json::to_string_pretty(&error_json(&e))?);
            std::process::exit(1);
        }
        // The `Display` carries the cause and the completed steps.
        Err(e) => Err(anyhow!(e)),
    }
}

/// One line per btrfs blocker, as the preflight text shows it.
fn btrfs_blocker_line(b: &SubvolumeBlocker) -> String {
    let b = match b {
        SubvolumeBlocker::Uninspected(u) => {
            return format!(
                "{}, so it may hold the subvolume; the node refuses the delete while it runs",
                u.process
            );
        }
        SubvolumeBlocker::Node(b) => b,
    };
    match b {
        BtrfsBlocker::Denied { rule, reason } => {
            format!("denied by the node policy ({rule}): {reason}")
        }
        BtrfsBlocker::TopLevel => "it is the filesystem's top level".to_string(),
        BtrfsBlocker::DefaultSubvolume => "it is the filesystem's default subvolume".to_string(),
        BtrfsBlocker::NestedSubvolume { path, subvolume_id } => {
            format!("nested subvolume {path} (id {subvolume_id})")
        }
        BtrfsBlocker::Mounted { mount_point, root } => {
            format!("mounted at {mount_point} (root {root})")
        }
        BtrfsBlocker::MountBeneath {
            mount_point,
            fs_type,
        } => format!("{fs_type} mount at or beneath it: {mount_point}"),
        BtrfsBlocker::NamespaceMount {
            pid,
            comm,
            container,
            ..
        } => format!(
            "mounted in another mount namespace (pid {pid} {comm}{})",
            container
                .as_deref()
                .map(|c| format!(", container {c}"))
                .unwrap_or_default()
        ),
        BtrfsBlocker::OpenReference {
            pid,
            comm,
            container,
        } => format!(
            "in use by pid {pid} {comm}{}",
            container
                .as_deref()
                .map(|c| format!(", container {c}"))
                .unwrap_or_default()
        ),
        BtrfsBlocker::ProjectDirectory { project } => {
            format!("it is compose project {project}'s directory")
        }
        BtrfsBlocker::ScanTruncated => {
            "the process scan was cut short; not every user could be checked".to_string()
        }
    }
}

/// A human-readable btrfs destroy preflight on the inventory node `node`,
/// escaped for the terminal like [`render_preflight`].
pub fn render_btrfs_preflight(pre: &SubvolumePreflight, node: &str) -> String {
    escape_text(&render_btrfs_preflight_raw(pre, node)).into_owned()
}

fn render_btrfs_preflight_raw(pre: &SubvolumePreflight, node: &str) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "Destroy preflight for btrfs subvolume {} on {node} (id {}, uuid {})",
        pre.dataset, pre.subvolume_id, pre.uuid
    );
    let _ = writeln!(s, "\nSnapshots ({}):", pre.snapshots.len());
    for snap in &pre.snapshots {
        let _ = writeln!(s, "  {snap}");
    }
    if !pre.containers_known {
        let _ = writeln!(
            s,
            "\nContainer names could not be read; processes are listed by pid."
        );
    }
    if pre.blockers.is_empty() {
        let _ = writeln!(s, "\nNo blockers.");
    } else {
        let _ = writeln!(s, "\nBlockers ({}):", pre.blockers.len());
        for b in &pre.blockers {
            let _ = writeln!(s, "  - {}", btrfs_blocker_line(b));
        }
    }
    s
}

/// [`run`] for a btrfs subvolume path: no hold can be released (btrfs has
/// none), `accept_uninspected` covers this command's own check only (the
/// helper refuses while any blocker or uninspected process stands), and the
/// subvolume alone is deleted, never recursively.
async fn run_btrfs(
    inv: &Inventory,
    cfg: &Config,
    runner: Arc<dyn SshRunner>,
    req: Request<'_>,
) -> Result<bool> {
    if req.remediations.release_holds {
        return Err(HlError::InvalidInput {
            message: "--release-holds is ZFS-only: btrfs has no user holds".to_string(),
        }
        .into());
    }
    let path = SubvolumePath::parse(req.dataset)?;
    let (mgr, node) = btrfs_target::resolve_btrfs_target(
        inv,
        &runner,
        &cfg.deploy_user,
        req.node,
        hlctrl_core::fs::capability::Capability::Datasets,
        crate::CLI_CALLER,
    )
    .await?;
    let pre = mgr.destroy_preflight(&path).await?;
    let k3s = k3s_users(inv, cfg, runner.as_ref(), &node, &[&pre.dataset]).await;
    if req.dry_run {
        if req.json {
            let mut v = serde_json::to_value(&pre)?;
            v["node"] = json!(node);
            println!("{}", serde_json::to_string_pretty(&with_k3s(v, &k3s))?);
        } else {
            print!(
                "{}{}",
                render_btrfs_preflight(&pre, &node),
                render_k3s(&k3s)
            );
        }
        // Whatever is accepted: the helper refuses the delete while a process
        // it cannot inspect runs.
        return Ok(pre.blockers.is_empty());
    }
    if req.json {
        eprint!(
            "{}{}",
            render_btrfs_preflight(&pre, &node),
            render_k3s(&k3s)
        );
    } else {
        print!(
            "{}{}",
            render_btrfs_preflight(&pre, &node),
            render_k3s(&k3s)
        );
    }
    if !req.yes {
        if !std::io::stdin().is_terminal() {
            bail!("refusing to destroy {path} without --yes: stdin is not a terminal");
        }
        eprint!("\nThis deletes btrfs subvolume {path} on {node}. Type its path to confirm: ");
        std::io::stderr().flush()?;
        let mut typed = String::new();
        std::io::stdin().read_line(&mut typed)?;
        if strip_line_ending(&typed) != path.to_string() {
            bail!("confirmation did not match {path}; nothing was destroyed");
        }
    }
    let out = mgr
        .destroy_subvolume(&path, req.remediations.accept_uninspected)
        .await?;
    // The delete already happened: a changelog failure is reported, never a
    // failed destroy.
    let changelog = hlctrl_core::changelog::log_change(
        cfg,
        &GitRepo::new(&cfg.state_root),
        &tokio::sync::RwLock::new(()),
        ChangeRecord {
            area: "btrfs",
            op: "dataset.destroy",
            node: &node,
            subject: &out.dataset,
        },
        req.reason,
        req.changelog,
    )
    .await;
    if req.json {
        let mut v = serde_json::to_value(&out)?;
        v["node"] = json!(node);
        v["changelog"] = changelog;
        println!("{}", serde_json::to_string_pretty(&v)?);
    } else {
        println!(
            "Destroyed btrfs subvolume {} on {}.",
            escape_line(&out.dataset.to_string()),
            escape_line(&node)
        );
        if let Some(error) = changelog.get("error") {
            eprintln!("warning: changelog entry not written: {error}");
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_core::fs::btrfs_mutate::UninspectedBlocker;
    use hlctrl_core::fs::destroy::{CompletedStep, DryRun, SnapshotHold};
    use hlctrl_core::fs::holders::{HolderScan, UninspectedProcess};

    fn ds(s: &str) -> DatasetName {
        DatasetName::parse(s).unwrap()
    }

    fn preflight() -> DestroyPreflight {
        DestroyPreflight {
            dataset: "tank/app".into(),
            datasets: vec![],
            snapshots: vec![],
            holds: vec![
                SnapshotHold {
                    snapshot: "tank/app@s1".into(),
                    tag: "keep".into(),
                    timestamp: "Mon".into(),
                },
                SnapshotHold {
                    snapshot: "tank/app@s2".into(),
                    tag: "a b".into(),
                    timestamp: "Tue".into(),
                },
            ],
            dry_run: DryRun::default(),
            mounts: vec![],
            holders: HolderScan::default(),
            blockers: vec![],
        }
    }

    #[test]
    fn no_flags_requests_no_remediation() {
        let o = options_from_preflight(&preflight(), Remediations::default());
        assert!(o.release_holds.is_empty());
    }

    #[test]
    fn flags_name_exactly_what_the_preflight_reported() {
        let o = options_from_preflight(
            &preflight(),
            Remediations {
                release_holds: true,
                ..Remediations::default()
            },
        );
        assert_eq!(o.release_holds.len(), 2);
        assert_eq!(o.release_holds[1].tag, "a b", "a tag keeps its whitespace");
    }

    #[test]
    fn confirmation_requires_the_exact_name() {
        let d = ds("tank/app");
        assert!(confirmation_matches("tank/app\n", &d));
        assert!(confirmation_matches("tank/app\r\n", &d));
        assert!(confirmation_matches("tank/app", &d));
        for bad in [
            "tank/app \n",
            " tank/app\n",
            "tank\n",
            "",
            "y\n",
            "tank/app/x\n",
        ] {
            assert!(!confirmation_matches(bad, &d), "{bad:?} accepted");
        }
    }

    #[test]
    fn render_lists_holds_and_blockers() {
        let text = render_preflight(&preflight(), "box4");
        assert!(text.starts_with("Destroy preflight for tank/app on box4\n"));
        assert!(text.contains("tank/app@s1"));
        assert!(!text.contains("NFS"), "{text}");
        assert!(text.contains("Blockers: none"));
    }

    #[test]
    fn a_mount_unit_is_shown_with_its_mount_and_as_a_blocker() {
        use hlctrl_core::fs::destroy::DatasetMount;
        use hlctrl_core::fs::mountinfo::DevId;
        let mut pre = preflight();
        pre.mounts = vec![DatasetMount {
            source: "tank/app".into(),
            mount_point: "/srv/app".into(),
            dev: DevId { major: 0, minor: 9 },
            covered: false,
            unit: Some("srv-app.mount".into()),
        }];
        pre.blockers = vec![Blocker::SystemdMountUnit {
            dataset: "tank/app".into(),
            mount_point: "/srv/app".into(),
            unit: "srv-app.mount".into(),
        }];
        let text = render_preflight(&pre, "box4");
        assert!(
            text.contains("  tank/app on /srv/app (unit srv-app.mount)\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "  - tank/app at /srv/app has the systemd mount unit srv-app.mount declared for it"
            ),
            "{text}"
        );
        let json = preflight_json(&pre, "box4", &pre.blockers);
        assert_eq!(json["blockers"][0]["kind"], "systemd_mount_unit");
        assert_eq!(json["mounts"][0]["unit"], "srv-app.mount");
    }

    #[test]
    fn overlays_are_listed_with_their_directories_and_containers() {
        use hlctrl_core::fs::holders::{ContainerRef, OverlayDir, OverlayMount, OverlayOption};
        let mut pre = preflight();
        let overlay = OverlayMount {
            mount_point: "/srv/merged".into(),
            mnt_ns: 4026531841,
            host_namespace: true,
            dirs: vec![OverlayDir {
                option: OverlayOption::Upperdir,
                path: "/tank/app/up".into(),
            }],
            containers: vec![ContainerRef {
                name: "web".into(),
                id: "w".repeat(64),
            }],
        };
        pre.holders.overlays = vec![overlay.clone()];
        pre.blockers = vec![Blocker::OverlayMount {
            mount_point: overlay.mount_point.clone(),
            mnt_ns: overlay.mnt_ns,
            host_namespace: true,
            dirs: overlay.dirs.clone(),
            containers: overlay.containers.clone(),
        }];
        let text = render_preflight(&pre, "box4");
        assert!(
            text.contains(
                "Overlay mounts on the dataset (1):\n  /srv/merged (host namespace): \
                 upperdir=/tank/app/up; containers: web\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("  - overlay mounted at /srv/merged (host namespace) keeps"),
            "{text}"
        );
        let v = preflight_json(&pre, "box4", &pre.unresolved(&DestroyOptions::default()));
        assert_eq!(v["unresolved"][0]["kind"], "overlay_mount");
        assert_eq!(v["unresolved"][0]["dirs"][0]["option"], "upperdir");
        assert_eq!(v["holders"]["overlays"][0]["containers"][0]["name"], "web");
    }

    #[test]
    fn the_dry_run_line_omits_reclaim_when_zfs_reports_no_figure() {
        let mut pre = preflight();
        pre.dry_run.ok = true;
        pre.dry_run.would_destroy = vec!["tank/app".into()];
        pre.dry_run.would_reclaim = None;
        let text = render_preflight(&pre, "box4");
        assert!(
            text.contains("Dry run: would destroy 1 object(s)\n"),
            "{text}"
        );
        assert!(!text.contains("reclaim"), "{text}");

        pre.dry_run.would_reclaim = Some("1.2G".into());
        let text = render_preflight(&pre, "box4");
        assert!(
            text.contains("Dry run: would destroy 1 object(s), reclaim 1.2G\n"),
            "{text}"
        );
    }

    #[test]
    fn a_dry_run_is_judged_with_the_requested_remediations() {
        // The holds block a bare destroy, but not one that releases them: the
        // dry run's exit status must say what the same flags would do.
        let mut pre = preflight();
        pre.blockers = pre
            .holds
            .iter()
            .map(|h| Blocker::Hold {
                snapshot: h.snapshot.clone(),
                tag: h.tag.clone(),
            })
            .chain([Blocker::LegacyMount {
                dataset: "tank/app".into(),
            }])
            .collect();
        let bare = options_from_preflight(&pre, Remediations::default());
        assert_eq!(pre.unresolved(&bare).len(), 3);
        let releasing = options_from_preflight(
            &pre,
            Remediations {
                release_holds: true,
                ..Remediations::default()
            },
        );
        assert_eq!(
            pre.unresolved(&releasing),
            [Blocker::LegacyMount {
                dataset: "tank/app".into()
            }],
            "a blocker no flag covers stays"
        );
    }

    fn unseen() -> UninspectedProcess {
        UninspectedProcess {
            pid: 4242,
            comm: Some("fuse-overlayfs".into()),
            what: vec!["cwd".into()],
            errno: 13,
        }
    }

    #[test]
    fn an_uninspected_process_is_named_and_cleared_only_by_its_flag() {
        let mut pre = preflight();
        pre.holds.clear();
        pre.blockers = vec![Blocker::UninspectedProcess(unseen())];
        let text = render_preflight(&pre, "box4");
        assert!(
            text.contains("  - process 4242 (fuse-overlayfs) could not be inspected"),
            "{text}"
        );
        let opts = |release_holds, accept_uninspected| {
            options_from_preflight(
                &pre,
                Remediations {
                    release_holds,
                    accept_uninspected,
                },
            )
        };
        assert_eq!(pre.unresolved(&opts(true, false)).len(), 1);
        assert!(pre.unresolved(&opts(false, true)).is_empty());
    }

    #[test]
    fn dry_run_json_carries_the_unresolved_blockers() {
        let mut pre = preflight();
        pre.blockers = vec![
            Blocker::Hold {
                snapshot: "tank/app@s1".into(),
                tag: "keep".into(),
            },
            Blocker::LegacyMount {
                dataset: "tank/app".into(),
            },
        ];
        let opts = options_from_preflight(
            &pre,
            Remediations {
                release_holds: true,
                ..Remediations::default()
            },
        );
        let v = preflight_json(&pre, "box4", &pre.unresolved(&opts));
        assert_eq!(v["node"], "box4");
        assert_eq!(v["blockers"].as_array().unwrap().len(), 2);
        let unresolved = v["unresolved"].as_array().unwrap();
        assert_eq!(unresolved.len(), 1);
        assert_eq!(unresolved[0]["kind"], "legacy_mount");
    }

    #[test]
    fn error_json_carries_the_completed_steps() {
        let e = DestroyError::StillPresent {
            dataset: "tank/app".into(),
            completed: vec![CompletedStep::Destroyed {
                dataset: "tank/app".into(),
            }],
        };
        let v = error_json(&e);
        assert_eq!(v["completed_steps"][0]["step"], "destroyed");
        assert!(v["error"].as_str().unwrap().contains("tank/app"));
        assert!(v.get("blockers").is_none());
    }

    /// A lock held elsewhere names who holds it: tool, op, pid and age.
    #[test]
    fn a_held_lock_renders_its_holders() {
        use hlctrl_core::priv_client::proto::ops::{
            Holder, HolderTool, LockHolder, LockKind, LockMode, LockRef,
        };
        let locked = hlctrl_core::HlError::Locked {
            message: "dataset pool/app is held by another holder".into(),
            holders: vec![LockHolder {
                key: LockRef {
                    kind: LockKind::Dataset,
                    name: "pool/app".into(),
                },
                mode: LockMode::Ex,
                pid: 4242,
                peer_uid: None,
                holder: Some(Holder {
                    tool: HolderTool::Mcp,
                    op: "dataset_destroy".into(),
                    reason: None,
                }),
                since: Some("2026-01-01T00:00:00Z".into()),
            }],
            data: Default::default(),
        };
        let e = DestroyError::Fs(hlctrl_core::fs::error::FsError::zfs_call(
            "Failed to lock pool/app for the destroy",
            locked,
        ));
        let text = error_json(&e)["error"].as_str().unwrap().to_string();
        assert!(
            text.contains("held by mcp dataset_destroy (pid 4242, "),
            "{text}"
        );
    }

    #[test]
    fn error_json_carries_the_blockers_of_a_refusal() {
        let e = DestroyError::Blocked {
            dataset: "tank/app".into(),
            unresolved: vec![Blocker::PoolRoot {
                dataset: "tank".into(),
            }],
        };
        let v = error_json(&e);
        assert_eq!(v["blockers"][0]["kind"], "pool_root");
    }

    /// `--dry-run` answers whether the delete would go through: on btrfs not
    /// while a process cannot be inspected, whatever is accepted, since the
    /// helper refuses it; with nothing in the way it would.
    #[tokio::test]
    async fn a_btrfs_dry_run_fails_on_an_accepted_uninspected_process() {
        use hlctrl_core::lifecycle::lab::{Filesystem, Lab, NODE};
        let Some(lab) = Lab::with(Filesystem::Btrfs) else {
            return;
        };
        let media = lab.apps().join("media");
        // Not a project any more, so the process alone is in the way.
        std::fs::remove_file(media.join("compose.yaml")).unwrap();
        let cfg = Config::with_state_root(std::path::PathBuf::from("/nonexistent"));
        let inv = lab.inventory();
        let dataset = media.display().to_string();
        let dry_run = |accept_uninspected| {
            run(
                &inv,
                &cfg,
                Arc::new(lab.h.clone()),
                Request {
                    dataset: &dataset,
                    node: Some(NODE),
                    dry_run: true,
                    yes: false,
                    remediations: Remediations {
                        accept_uninspected,
                        ..Remediations::default()
                    },
                    json: true,
                    reason: None,
                    changelog: Default::default(),
                },
            )
        };
        assert!(dry_run(false).await.unwrap());
        lab.uninspected(4242, "fuse-overlayfs");
        assert!(!dry_run(false).await.unwrap());
        assert!(!dry_run(true).await.unwrap());
    }

    #[test]
    fn the_btrfs_preflight_names_each_blocker() {
        let pre = SubvolumePreflight {
            backend: "btrfs",
            dataset: "/mnt/data/web".into(),
            subvolume_id: 300,
            uuid: "u-300".into(),
            fs_path: "@data/web".into(),
            snapshots: vec!["/mnt/data/web/.snapshots/pre-x-20240101T000000".into()],
            containers_known: false,
            blockers: vec![
                SubvolumeBlocker::Node(BtrfsBlocker::NestedSubvolume {
                    path: ".snapshots/pre-x-20240101T000000".into(),
                    subvolume_id: 301,
                }),
                SubvolumeBlocker::Node(BtrfsBlocker::OpenReference {
                    pid: 7,
                    comm: "sh".into(),
                    container: Some("web-1".into()),
                }),
                SubvolumeBlocker::Uninspected(UninspectedBlocker { process: unseen() }),
            ],
        };
        let text = render_btrfs_preflight(&pre, "desk");
        assert!(text.contains("/mnt/data/web on desk (id 300"), "{text}");
        assert!(
            text.contains("nested subvolume .snapshots/pre-x-20240101T000000 (id 301)"),
            "{text}"
        );
        assert!(
            text.contains("in use by pid 7 sh, container web-1"),
            "{text}"
        );
        assert!(
            text.contains("process 4242 (fuse-overlayfs) could not be inspected"),
            "{text}"
        );
        assert!(text.contains("Container names could not be read"), "{text}");
    }
}
