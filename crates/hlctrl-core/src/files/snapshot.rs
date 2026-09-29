//! Pre-write snapshots for `hlctrl-mcp`'s file-write surface.
//!
//! `docs/file-management-design.md` §5 step 6 requires a snapshot before
//! every file write, and [`crate::fs::preop::PreOpSnapshotter`] is the
//! primitive that takes one — but it needs a constructed `&dyn FsBase`, and
//! the only existing constructor path (`hlctrl-deploy`'s
//! `create_storage_manager`) needs the per-project dataset/subvolume
//! configuration out of a `deploy.json`. `hlctrl-mcp` has none of that for an
//! arbitrary service; `docs/operation-safety-architecture.md` §12 documents
//! the resulting gap (every write reporting `"snapshot": null`).
//!
//! This module closes it without ever touching `deploy.json`, because both
//! backends can discover the volume that owns a path *from the path itself*:
//!
//! - ZFS: [`ZfsExtras::resolve_volume_for_path`] — longest-mountpoint-prefix
//!   match over `zfs list -o name,mountpoint`, matched component-wise.
//! - btrfs: [`BtrfsExtras::subvolume_show`] — `btrfs subvolume show <path>`
//!   resolves to the subvolume that *contains* `path`, not only to a path
//!   that is itself a subvolume root (this is `libbtrfsutil`'s own
//!   `btrfs_util_subvolume_id` semantics, and is what
//!   `docs/operation-safety-architecture.md` §9.1 calls "Path→volume
//!   resolution").
//!
//! Two backend managers are built per call: an **enumeration** one, with an
//! empty dataset/subvolume list, used only to resolve which volume owns the
//! path; and a **snapshot** one, configured with exactly that one volume,
//! handed to [`PreOpSnapshotter`]. Both carry the node's own
//! [`PathGuard`] — a snapshot of a floor-denied dataset is refused by the
//! guard, not by luck.
//!
//! # Fail-closed, per §5
//!
//! [`capture_pre_write`]'s three-way return mirrors
//! [`PreOpSnapshot`](crate::fs::preop::PreOpSnapshot) exactly, and for the
//! same reason: a backend/volume that genuinely has nothing to snapshot is
//! `Ok(None)`, never an error, but a snapshot that was *attempted* and
//! failed is always `Err` — never silently downgraded to `Ok(None)`. Losing
//! that distinction here would be worse than not writing this module at
//! all: a caller reading `Ok(None)` as "proceed" would write over a target
//! it believed had a rollback point.

use std::collections::HashMap;
use std::sync::Arc;

use crate::error::{HlError, Result};
use crate::files::target::ResolvedFile;
use crate::fs::btrfs::BtrfsManager;
use crate::fs::guard::PathGuard;
use crate::fs::model::Backend;
use crate::fs::preop::{PreOpSlug, PreOpSnapshot, PreOpSnapshotter};
use crate::fs::resolve::backend_for_node;
use crate::fs::spec::{DatasetConfig, SubvolumeConfig};
use crate::fs::traits::{BtrfsExtras, ZfsExtras};
use crate::fs::zfs::ZfsManager;
use crate::inventory::NodeEntry;
use crate::ssh::SshRunner;

/// Take a pre-operation snapshot of whatever volume owns `resolved`'s path,
/// before `hlctrl-mcp` writes to it.
///
/// # Returns
///
/// - `Ok(Some(ids))` — a snapshot was taken. `ids` is the rendered
///   (`Display`) form of one [`crate::fs::model::SnapshotId`] per
///   dataset/subvolume snapshotted.
/// - `Ok(None)` — there was genuinely nothing to snapshot: the node has no
///   snapshot-capable backend ([`backend_for_node`] is `None`), or no
///   dataset/subvolume owns this path. Not a failure; the write may
///   proceed.
/// - `Err(_)` — a snapshot was attempted and failed (§5: "Reversible
///   requires a snapshot to exist, and a failed snapshot fails the call").
///   The caller must abort the write.
///
/// # Errors
///
/// - The node's `fs_rules` do not compile into a [`PathGuard`]
///   ([`HlError::Config`], via [`NodeEntry::path_guard`]).
/// - `resolved.service` is not a valid [`PreOpSlug`]
///   ([`HlError::InvalidInput`]) — see "Slug handling" below.
/// - Volume resolution itself is refused by the guard (a real candidate
///   exists but a block entry or the hardcoded floor covers it) —
///   propagated from `resolve_volume_for_path`/`subvolume_show`.
/// - The snapshot command fails, for any reason [`PreOpSnapshotter::capture`]
///   fails for: a guard refusal on the actual `Operation::Snapshot` check, a
///   non-zero remote exit, or a transport failure.
///
/// # Slug handling
///
/// The pre-op snapshot name is `pre-<slug>-<timestamp>`, and the slug is
/// derived from `resolved.service`. [`PreOpSlug::parse`] fails closed by
/// design — "a bad slug is rejected, never sanitized into a different one"
/// (see its module docs) — and this function keeps that contract rather than
/// silently rewriting an unusual service name into something that parses.
/// **Decision: reject, don't sanitize.** A service name reaching this
/// function has already resolved to a real, discovered service (`which`/
/// discovery upstream), so an invalid slug here means the service's own name
/// falls outside `[A-Za-z0-9_.-]` — a genuine, rare configuration surprise,
/// not routine input a caller can be expected to have sanitized already.
/// Silently transliterating it would name the rollback point after a string
/// nobody asked for, which an operator auditing snapshots later has no way
/// to connect back to the write it protected. Returning `Err` instead means
/// the write itself is refused (per the fail-closed contract above) rather
/// than proceeding under a silently different name.
pub async fn capture_pre_write(
    runner: Arc<dyn SshRunner>,
    entry: &NodeEntry,
    resolved: &ResolvedFile,
) -> Result<Option<Vec<String>>> {
    // No snapshot-capable backend at all. `ZfsManager` and `BtrfsManager`
    // both hardcode `supports_snapshots() == true` in their `StorageManager`
    // impls, so the only way to reach the "no capability" skip today is for
    // `backend_for_node` to answer `None` — a node with neither
    // `filesystem: zfs|btrfs` nor the legacy `zfs: true` bool. Checked here,
    // before any guard is built or any command runs.
    let Some(backend) = backend_for_node(entry) else {
        return Ok(None);
    };

    let guard = entry.path_guard()?;
    let slug = parse_slug(&resolved.service)?;

    match backend {
        Backend::Zfs => {
            capture_zfs(
                runner,
                &resolved.host,
                &resolved.user,
                guard,
                &resolved.path,
                &slug,
            )
            .await
        }
        Backend::Btrfs => {
            capture_btrfs(
                runner,
                &resolved.host,
                &resolved.user,
                guard,
                &resolved.service_dir,
                &slug,
            )
            .await
        }
    }
}

/// Parse `service` as a [`PreOpSlug`], per the "Slug handling" contract
/// documented on [`capture_pre_write`]: reject, never sanitize.
fn parse_slug(service: &str) -> Result<PreOpSlug> {
    PreOpSlug::parse(service).map_err(|e| HlError::InvalidInput {
        message: format!(
            "service name {service:?} is not a valid pre-operation snapshot slug ({e}); \
             refusing to snapshot under a silently different name than the write it protects"
        ),
    })
}

/// ZFS half of [`capture_pre_write`].
async fn capture_zfs(
    runner: Arc<dyn SshRunner>,
    host: &str,
    user: &str,
    guard: PathGuard,
    path: &str,
    slug: &PreOpSlug,
) -> Result<Option<Vec<String>>> {
    // An enumeration-only manager: empty dataset list, used solely to
    // resolve the owning dataset from `path`. `resolve_volume_for_path`
    // enumerates every filesystem's mountpoint under a broad
    // `Operation::Enumerate` read, so an unconfigured `guard` still sees
    // everything; only a resolved *winner* that a block entry or the
    // hardcoded floor covers turns into `Err` here (see the doc comment on
    // `ZfsExtras::resolve_volume_for_path`).
    let probe = ZfsManager::new(Arc::clone(&runner), host, user, Vec::new(), None)
        .with_guard(guard.clone());
    let resolution = probe.resolve_volume_for_path(path).await?;
    let Some(volume) = resolution.volume else {
        // No dataset's mountpoint is a component-wise prefix of `path` —
        // the path-resolution equivalent of `SkipReason::NoTargets`.
        // Nothing to snapshot; the write may proceed.
        return Ok(None);
    };

    // `ZfsManager::snapshot`/`dataset_exists` (`fs/zfs.rs`) read only
    // `DatasetConfig::name` off each configured dataset — `mountpoint`,
    // `owner`, `group` and `properties` are consulted solely by
    // `prepare()`/`validate_dataset()`, neither of which a pre-op capture
    // ever calls. The placeholders below never reach a command or a log
    // line this path emits.
    let dataset = DatasetConfig {
        name: volume,
        mountpoint: "(unused: not read by the pre-op snapshot path)".to_string(),
        owner: "root".to_string(),
        group: "root".to_string(),
        properties: HashMap::new(),
    };
    let mgr = ZfsManager::new(runner, host, user, vec![dataset], None).with_guard(guard);
    let outcome = PreOpSnapshotter::new(&mgr).capture(slug).await?;
    Ok(flatten(outcome))
}

/// btrfs half of [`capture_pre_write`].
async fn capture_btrfs(
    runner: Arc<dyn SshRunner>,
    host: &str,
    user: &str,
    guard: PathGuard,
    service_dir: &str,
    slug: &PreOpSlug,
) -> Result<Option<Vec<String>>> {
    // As above: an enumeration-only manager, used solely to confirm a
    // subvolume owns `service_dir` before committing to it as the snapshot
    // source. `subvolume_show` resolves `service_dir` to whichever
    // subvolume *contains* it, so this also tolerates a service directory
    // that is not itself a subvolume boundary — the discovered subvolume is
    // then simply a coarser (ancestor) one. The real `btrfs subvolume
    // snapshot -r` issued below is the final, authoritative check of
    // whether `service_dir` is actually a subvolume root: if it is not,
    // that command fails and this function returns `Err`, never a silent
    // `Ok(None)` — see the fail-closed note in the module docs.
    let probe = BtrfsManager::new(Arc::clone(&runner), host, user, Vec::new(), None)
        .with_guard(guard.clone());
    if probe.subvolume_show(service_dir).await?.is_none() {
        // This means exactly one thing: the guard denied the
        // `Operation::Enumerate` read on `service_dir`. `subvolume_show`
        // returns `Ok(None)` *only* for a guard denial (`fs/btrfs.rs`); a
        // failed `btrfs subvolume show` is an `Err`, and a successful one is
        // always `Ok(Some(..))` — even empty output parses to a default
        // `SubvolumeInfo`. So btrfs has no equivalent of ZFS's "no mountpoint
        // owns this path" skip: a path the guard permits and btrfs can see
        // always resolves to some containing subvolume.
        return Ok(None);
    }

    let subvolume = SubvolumeConfig {
        path: service_dir.to_string(),
        // Unused by the snapshot path (`snapshot_one` in `fs/btrfs.rs`
        // reads only `SubvolumeConfig::path`); see the ZFS half's comment.
        owner: "root".to_string(),
        group: "root".to_string(),
    };
    let mgr = BtrfsManager::new(runner, host, user, vec![subvolume], None).with_guard(guard);
    let outcome = PreOpSnapshotter::new(&mgr).capture(slug).await?;
    Ok(flatten(outcome))
}

/// Flatten [`PreOpSnapshot`] into this module's return shape.
///
/// `SkipReason::NoTargets` can still occur here even after this module's own
/// resolution step found a candidate — a TOCTOU race (the dataset/subvolume
/// vanished between the probe and the snapshot attempt) — and is handled the
/// same way: `Ok(None)`, not an error, per `PreOpSnapshotter`'s own
/// skip-is-not-failing contract.
fn flatten(outcome: PreOpSnapshot) -> Option<Vec<String>> {
    match outcome {
        PreOpSnapshot::Captured(c) => Some(c.ids().iter().map(ToString::to_string).collect()),
        PreOpSnapshot::Skipped(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SshError;
    use crate::fs::guard::PathGuard;
    use crate::inventory::FsRules;
    use crate::ssh::{MockSshRunner, SshOutput};

    // ── fixtures ─────────────────────────────────────────────────────────

    fn ok(stdout: &str) -> std::result::Result<SshOutput, SshError> {
        Ok(SshOutput::ok(stdout))
    }

    fn nonzero(code: i32, stderr: &str) -> std::result::Result<SshOutput, SshError> {
        Ok(SshOutput {
            stdout: String::new(),
            stderr: stderr.to_string(),
            exit_code: code,
        })
    }

    fn zfs_entry(allow_dataset_glob: &str) -> NodeEntry {
        NodeEntry {
            context: None,
            ssh_host: "host".into(),
            ssh_user: "admin".into(),
            ssh_aliases: vec![],
            docker_root: Some("/mnt".into()),
            zfs: true,
            filesystem: Some("zfs".into()),
            roles: vec![],
            enabled: true,
            fs_rules: FsRules {
                allow_datasets: vec![allow_dataset_glob.to_string()],
                ..Default::default()
            },
        }
    }

    fn btrfs_entry(allow_path_glob: &str) -> NodeEntry {
        NodeEntry {
            context: None,
            ssh_host: "host".into(),
            ssh_user: "admin".into(),
            ssh_aliases: vec![],
            docker_root: Some("/mnt".into()),
            zfs: false,
            filesystem: Some("btrfs".into()),
            roles: vec![],
            enabled: true,
            fs_rules: FsRules {
                allow_paths: vec![allow_path_glob.to_string()],
                ..Default::default()
            },
        }
    }

    fn unsupported_entry() -> NodeEntry {
        NodeEntry {
            context: None,
            ssh_host: "host".into(),
            ssh_user: "admin".into(),
            ssh_aliases: vec![],
            docker_root: Some("/mnt".into()),
            zfs: false,
            filesystem: None,
            roles: vec![],
            enabled: true,
            fs_rules: FsRules::default(),
        }
    }

    fn resolved(service: &str, service_dir: &str, path: &str) -> ResolvedFile {
        ResolvedFile {
            service: service.to_string(),
            node: "node".to_string(),
            host: "host".to_string(),
            user: "admin".to_string(),
            service_dir: service_dir.to_string(),
            path: path.to_string(),
            exists: true,
            guard: PathGuard::new(),
            docker_root: "/mnt".to_string(),
            redaction: None,
        }
    }

    fn recorded(runner: &MockSshRunner) -> Vec<String> {
        runner
            .recorded_calls()
            .into_iter()
            .map(|(_, _, cmd)| cmd)
            .collect()
    }

    /// Replace the trailing `-<YYYYmmddTHHMMSS>` of every token that carries
    /// one with `-<ts>`, mirroring `fs::preop`'s own test helper, so an
    /// emitted command compares byte-for-byte against a literal.
    fn mask_timestamps(command: &str) -> String {
        command
            .split(' ')
            .map(|token| match token.rsplit_once('-') {
                Some((head, tail))
                    if tail.len() == 15
                        && tail.as_bytes()[8] == b'T'
                        && tail
                            .bytes()
                            .enumerate()
                            .all(|(i, b)| i == 8 || b.is_ascii_digit()) =>
                {
                    format!("{head}-<ts>")
                }
                _ => token.to_string(),
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    // ── no snapshot capability ──────────────────────────────────────────

    #[tokio::test]
    async fn a_node_with_no_backend_skips_with_zero_ssh_calls() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let entry = unsupported_entry();
        let file = resolved("myapp", "/mnt/myapp", "/mnt/myapp/config.yml");

        let result = capture_pre_write(runner.clone(), &entry, &file)
            .await
            .expect("a backend-less node must not error");

        assert_eq!(result, None);
        assert!(
            recorded(&runner).is_empty(),
            "no command may be issued for a backend-less node: {:?}",
            recorded(&runner)
        );
    }

    // ── ZFS: unresolvable path ──────────────────────────────────────────

    #[tokio::test]
    async fn zfs_an_unresolvable_path_skips_and_issues_no_snapshot_command() {
        let runner = Arc::new(MockSshRunner::new(vec![ok("pool/app\t/mnt/app\n")]));
        let entry = zfs_entry("pool/*");
        // No dataset's mountpoint (/mnt/app) is a component-wise prefix of
        // this path.
        let file = resolved("myapp", "/mnt/myapp", "/other/place/config.yml");

        let result = capture_pre_write(runner.clone(), &entry, &file)
            .await
            .expect("an unresolvable path must not error");

        assert_eq!(result, None);
        let cmds = recorded(&runner);
        assert_eq!(
            cmds.len(),
            1,
            "only the resolution listing may run: {cmds:?}"
        );
        assert!(
            !cmds[0].contains("zfs snapshot"),
            "no snapshot command may be emitted: {cmds:?}"
        );
    }

    // ── ZFS: success ─────────────────────────────────────────────────────

    #[tokio::test]
    async fn zfs_resolves_the_path_and_snapshots_the_owning_dataset() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/app\t/mnt/app\n"), // resolve_volume_for_path listing
            ok("pool/app\n"),           // dataset_exists probe
            ok(""),                     // zfs snapshot
            ok("dredge:ttl\t14d\n"),    // retention check
        ]));
        let entry = zfs_entry("pool/*");
        let file = resolved("myapp", "/mnt/app", "/mnt/app/config.yml");

        let result = capture_pre_write(runner.clone(), &entry, &file)
            .await
            .expect("a resolvable, permitted dataset must snapshot");

        let ids = result.expect("a snapshot must have been captured");
        assert_eq!(ids.len(), 1);
        assert!(ids[0].starts_with("pool/app@pre-myapp-"), "{ids:?}");

        let cmds: Vec<String> = recorded(&runner)
            .iter()
            .map(|c| mask_timestamps(c))
            .collect();
        assert_eq!(
            cmds,
            [
                "zfs list -Hp -t filesystem -o name,mountpoint",
                "sudo zfs list -H -o name pool/app 2>/dev/null",
                "sudo zfs snapshot pool/app@pre-myapp-<ts>",
                "zfs get -Hp -o property,value dredge:ttl pool/app",
            ]
        );
    }

    // ── ZFS: attempted and failed ───────────────────────────────────────

    #[tokio::test]
    async fn zfs_a_failing_snapshot_command_is_an_error_not_a_skip() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("pool/app\t/mnt/app\n"),
            ok("pool/app\n"),
            nonzero(1, "dataset is busy"),
        ]));
        let entry = zfs_entry("pool/*");
        let file = resolved("myapp", "/mnt/app", "/mnt/app/config.yml");

        let err = capture_pre_write(runner, &entry, &file)
            .await
            .expect_err("a snapshot that was attempted and failed must error, not skip");

        // Must not be mistaken for "nothing to snapshot" by anything in the
        // conversion chain — it is a real, typed failure.
        assert!(!matches!(err, HlError::InvalidInput { .. }));
        assert!(err.to_string().to_lowercase().contains("busy") || matches!(err, HlError::Fs(_)));
    }

    // ── btrfs ────────────────────────────────────────────────────────────

    #[tokio::test]
    async fn btrfs_node_takes_the_btrfs_path() {
        let runner = Arc::new(MockSshRunner::new(vec![
            ok("Name: app\n"), // probe subvolume_show
            ok("Name: app\n"), // subvolume_exists probe inside the snapshot manager
            ok(""),            // btrfs subvolume snapshot -r
        ]));
        let entry = btrfs_entry("/mnt/*");
        let file = resolved("myapp", "/mnt/app", "/mnt/app/config.yml");

        let result = capture_pre_write(runner.clone(), &entry, &file)
            .await
            .expect("a permitted btrfs subvolume must snapshot");

        let ids = result.expect("a snapshot must have been captured");
        assert_eq!(ids.len(), 1);
        assert!(ids[0].contains("/mnt/app/.snapshots/pre-myapp-"), "{ids:?}");

        let cmds: Vec<String> = recorded(&runner)
            .iter()
            .map(|c| mask_timestamps(c))
            .collect();
        assert_eq!(
            cmds,
            [
                "sudo btrfs subvolume show /mnt/app",
                "sudo btrfs subvolume show /mnt/app 2>/dev/null",
                "sudo btrfs subvolume snapshot -r /mnt/app /mnt/app/.snapshots/pre-myapp-<ts>",
            ]
        );
    }

    #[tokio::test]
    async fn btrfs_a_failed_resolution_probe_is_an_error_not_a_skip() {
        // The probe's `btrfs subvolume show` fails outright (e.g. the path
        // does not exist yet, or is not on a btrfs filesystem at all) —
        // a real command failure, not a guard denial, so this is the one
        // case that must surface as `Err`, never a silent skip.
        let runner = Arc::new(MockSshRunner::new(vec![nonzero(1, "not a subvolume")]));
        let entry = btrfs_entry("/mnt/*");
        let file = resolved("myapp", "/mnt/app", "/mnt/app/config.yml");

        let err = capture_pre_write(runner, &entry, &file)
            .await
            .expect_err("a failed resolution probe must not be read as \"nothing to snapshot\"");
        assert!(!matches!(err, HlError::InvalidInput { .. }), "{err:?}");
    }

    // ── slug handling ────────────────────────────────────────────────────

    /// The documented decision: an invalid slug is rejected, not sanitized —
    /// and rejected before any SSH call, so a bad service name never costs a
    /// wasted round trip either.
    #[tokio::test]
    async fn an_invalid_service_name_is_rejected_not_sanitized() {
        let runner = Arc::new(MockSshRunner::new(vec![]));
        let entry = zfs_entry("pool/*");
        // Space and '!' are both outside `PreOpSlug`'s accepted charset.
        let file = resolved("my service!", "/mnt/app", "/mnt/app/config.yml");

        let err = capture_pre_write(runner.clone(), &entry, &file)
            .await
            .expect_err("an unparseable slug must be refused");

        match err {
            HlError::InvalidInput { message } => {
                assert!(message.contains("my service!"), "{message}");
            }
            other => panic!("expected HlError::InvalidInput, got {other:?}"),
        }
        assert!(
            recorded(&runner).is_empty(),
            "an invalid slug must be caught before any command runs: {:?}",
            recorded(&runner)
        );
    }
}
