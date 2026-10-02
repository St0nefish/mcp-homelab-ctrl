//! Ask a node's sudo whether each registered pattern is granted.
//!
//! For every [`ElevatedPattern`] in scope for the node's filesystem backend
//! the probe runs `sudo -n -l <program> <fixed…> <placeholder…>` as the SSH
//! user. `sudo -l` with a command only *lists*: it reports whether the policy
//! permits that command line and runs nothing. `-n` makes it fail rather than
//! prompt when a password would be needed.
//!
//! The probe names the program **bare**, exactly as the tooling's own `sudo`
//! invocations do, so sudo resolves it the same way it will at run time and
//! prints the absolute path it matched. Each value hole contributes one
//! placeholder shaped like the real values
//! ([`HoleKind::probe_value`](super::HoleKind::probe_value)): a snapshot
//! hole sends `pool/hlctrl-probe@deploy-probe`, a path hole an absolute path.
//! The placeholders match a [`render`](super::render)ed rule, and also a
//! narrower rule that scopes the operand's shape — `zfs destroy *@deploy-*`
//! reports granted. A rule narrower than the placeholder (a specific dataset,
//! a specific directory, specific flags) still reports `not_granted` even
//! where the real operands would be permitted.
//!
//! **Scope.** A pattern whose [`Scope`] does not apply to the node's backend
//! ([`backend_for_node`]) is not probed and reports [`GrantStatus::Skipped`]:
//! a ZFS-only node is not asked about `btrfs`, nor a btrfs node about `zfs`;
//! a node with neither backend is asked only about the shared patterns.
//!
//! **One remote command per node.** Every in-scope probe runs in a single
//! shell script that prints each probe's exit code and merged output between
//! markers, so a node costs one SSH round trip, not one per pattern.
//!
//! This probe is the one `sudo` command not built from a pattern's
//! [`cmd`](ElevatedPattern::cmd): it is itself a grant check rather than a
//! grant, needs no rule (sudo answers `-l` for any user with a rule, subject
//! to its `listpw` default), and can only name a registered pattern.
//! [`check_registered`](super::check_registered) accepts it on that basis.

use serde_json::{Value, json};

use super::grant::sorted_patterns;
use super::{ElevatedPattern, SUDO, Scope};
use crate::error::{HlError, SshError};
use crate::frag;
use crate::fs::model::Backend;
use crate::fs::resolve::backend_for_node;
use crate::inventory::Inventory;
use crate::remote_cmd::RemoteCmd;
use crate::ssh::SshRunner;

/// The options of a grant probe, as they follow `sudo` on the wire.
pub(crate) const PROBE_FLAGS: &str = "-n -l ";

/// Line opening one probe's result in the batched output:
/// `@@hlctrl-probe <id> <exit code>`.
const RESULT_BEGIN: &str = "@@hlctrl-probe ";
/// Line closing one probe's result.
const RESULT_END: &str = "@@hlctrl-probe-end";

/// `sudo -n -l <program> <fixed…> <placeholder per value hole…>` for
/// `pattern`.
pub fn probe_cmd(pattern: &ElevatedPattern) -> Result<RemoteCmd, SshError> {
    let mut parts = Vec::with_capacity(5 + pattern.fixed.len());
    parts.push(SUDO.to_string());
    parts.extend(PROBE_FLAGS.split_whitespace().map(str::to_string));
    parts.push(pattern.program.name().to_string());
    parts.extend(pattern.fixed.iter().map(|w| w.as_str().to_string()));
    let mut cmd = RemoteCmd::from_elevated_parts(parts);
    for value in pattern.holes.iter().filter_map(|h| h.probe_value()) {
        cmd = cmd.arg(value)?;
    }
    Ok(cmd)
}

/// One shell command running every probe in `patterns`, each as
///
/// ```text
/// out=$( sudo -n -l … 2>&1); rc=$?; printf '@@hlctrl-probe %s %s\n%s\n@@hlctrl-probe-end\n' <id> "$rc" "$out";
/// ```
///
/// A probe's stdout and stderr are merged: sudo writes the matched command on
/// success and its reason on failure, and the exit code says which.
pub fn batch_probe_cmd(patterns: &[&'static ElevatedPattern]) -> Result<RemoteCmd, SshError> {
    let mut cmd = RemoteCmd::literal(frag!("true;"));
    for pattern in patterns {
        cmd = cmd
            .push_literal(frag!("out=$("))
            .append(probe_cmd(pattern)?)
            .push_literal(frag!(
                "2>&1); rc=$?; printf '@@hlctrl-probe %s %s\\n%s\\n@@hlctrl-probe-end\\n'"
            ))
            .arg(pattern.id)?
            .push_literal(frag!("\"$rc\" \"$out\";"));
    }
    Ok(cmd)
}

/// What a node's sudo said about one pattern.
#[derive(Debug)]
pub enum GrantStatus {
    /// sudo lists the command. `resolved` is its answer: the absolute path it
    /// matched, followed by the probe's arguments.
    Granted { resolved: String },
    /// sudo exited 1: no rule permits the command, listing it would need a
    /// password, or the program is not installed on the node (sudo cannot
    /// resolve it and says `<program>: command not found`). `stderr` is sudo's
    /// own explanation, possibly empty.
    NotGranted { stderr: String },
    /// Not probed: the pattern's scope does not apply to the node's
    /// filesystem backend (`backend`; `None` when the node has neither ZFS
    /// nor btrfs). The node does not run this command, so it needs no grant.
    Skipped {
        scope: Scope,
        backend: Option<Backend>,
    },
    /// The probe ran but failed some other way — sudo missing (exit 127), an
    /// unexpected exit code — carried as the [`SshError::RemoteExit`] the
    /// probe would have produced on its own.
    Failed(SshError),
    /// The batched output held no result for this pattern: the script stopped
    /// before reaching its probe.
    NoResult,
}

impl GrantStatus {
    /// `granted`, `not_granted`, `skipped` or `failed`.
    pub const fn code(&self) -> &'static str {
        match self {
            GrantStatus::Granted { .. } => "granted",
            GrantStatus::NotGranted { .. } => "not_granted",
            GrantStatus::Skipped { .. } => "skipped",
            GrantStatus::Failed(_) | GrantStatus::NoResult => "failed",
        }
    }
}

/// One pattern's probe result.
#[derive(Debug)]
pub struct GrantCheck {
    pub pattern: &'static ElevatedPattern,
    pub status: GrantStatus,
}

/// How many of a node's checks have each [`GrantStatus::code`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GrantCounts {
    pub granted: usize,
    pub not_granted: usize,
    pub skipped: usize,
    /// [`GrantStatus::Failed`] and [`GrantStatus::NoResult`].
    pub failed: usize,
}

impl GrantCounts {
    /// Count `checks` by status.
    pub fn of(checks: &[GrantCheck]) -> Self {
        let mut counts = Self::default();
        for c in checks {
            match c.status {
                GrantStatus::Granted { .. } => counts.granted += 1,
                GrantStatus::NotGranted { .. } => counts.not_granted += 1,
                GrantStatus::Skipped { .. } => counts.skipped += 1,
                GrantStatus::Failed(_) | GrantStatus::NoResult => counts.failed += 1,
            }
        }
        counts
    }

    /// The patterns in scope for the node: every check but the skipped ones.
    pub fn in_scope(&self) -> usize {
        self.granted + self.not_granted + self.failed
    }
}

/// One probe's result parsed from the batched output.
struct ProbeResult<'a> {
    id: &'a str,
    code: i32,
    output: String,
}

/// Split the batched output into per-probe results. Lines come from
/// `str::lines()` and are kept byte for byte; a probe's output is its lines
/// between the markers, joined with `\n`.
fn parse_batch(stdout: &str) -> Vec<ProbeResult<'_>> {
    let mut results = Vec::new();
    let mut lines = stdout.lines();
    while let Some(line) = lines.next() {
        let Some(header) = line.strip_prefix(RESULT_BEGIN) else {
            continue;
        };
        let Some((id, code)) = header.split_once(' ') else {
            continue;
        };
        let Ok(code) = code.parse::<i32>() else {
            continue;
        };
        let mut body = Vec::new();
        for l in lines.by_ref() {
            if l == RESULT_END {
                break;
            }
            body.push(l);
        }
        results.push(ProbeResult {
            id,
            code,
            output: body.join("\n"),
        });
    }
    results
}

/// Probe every registered pattern in scope for `backend` on `host` as
/// `user`, in one remote command; results are in id order, out-of-scope
/// patterns reported [`GrantStatus::Skipped`].
///
/// A transport failure (connection refused, timeout) returns
/// [`HlError::Unreachable`]: the node was not reached, so nothing about its
/// grants is known. Any other failure of the batch as a whole keeps its
/// [`SshError`] as [`HlError::Ssh`]. A probe's own failure is recorded on
/// its pattern.
pub async fn verify(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    backend: Option<Backend>,
) -> Result<Vec<GrantCheck>, HlError> {
    let patterns = sorted_patterns();
    let in_scope: Vec<&'static ElevatedPattern> = patterns
        .iter()
        .copied()
        .filter(|p| p.scope.applies_to(backend))
        .collect();
    let stdout = if in_scope.is_empty() {
        String::new()
    } else {
        runner
            .run_remote(host, user, &batch_probe_cmd(&in_scope)?)
            .await?
            .stdout
    };
    let mut results = parse_batch(&stdout);
    let checks = patterns
        .into_iter()
        .map(|pattern| {
            let status = if !pattern.scope.applies_to(backend) {
                GrantStatus::Skipped {
                    scope: pattern.scope,
                    backend,
                }
            } else {
                match results.iter().position(|r| r.id == pattern.id) {
                    None => GrantStatus::NoResult,
                    Some(i) => {
                        let r = results.swap_remove(i);
                        match r.code {
                            0 => GrantStatus::Granted { resolved: r.output },
                            1 => GrantStatus::NotGranted { stderr: r.output },
                            code => GrantStatus::Failed(SshError::RemoteExit {
                                node: host.to_string(),
                                code,
                                stderr: r.output,
                            }),
                        }
                    }
                }
            };
            GrantCheck { pattern, status }
        })
        .collect();
    Ok(checks)
}

/// One node's result from [`verify_nodes`].
#[derive(Debug)]
pub struct NodeGrantReport {
    /// Inventory name.
    pub node: String,
    /// The SSH host probed.
    pub host: String,
    /// The node's filesystem backend, which decides the patterns in scope.
    pub backend: Option<Backend>,
    pub result: Result<Vec<GrantCheck>, HlError>,
}

impl NodeGrantReport {
    /// [`GrantCounts`] of the node's checks; `None` when it was not checked.
    pub fn counts(&self) -> Option<GrantCounts> {
        self.result.as_deref().ok().map(GrantCounts::of)
    }
}

/// [`verify`] every enabled node in `inv`, or only `node`, concurrently.
///
/// `node` is a lookup key: it must name an enabled inventory node
/// ([`HlError::UnknownNode`] otherwise), and the probe goes to that entry's
/// `ssh_host`, scoped by its [`backend_for_node`]. A node that fails is
/// reported in its own [`NodeGrantReport::result`]; the others are still
/// probed.
pub async fn verify_nodes(
    runner: &dyn SshRunner,
    inv: &Inventory,
    user: &str,
    node: Option<&str>,
) -> Result<Vec<NodeGrantReport>, HlError> {
    let targets: Vec<(String, String, Option<Backend>)> = match node {
        Some(name) => {
            let entry =
                inv.get(name)
                    .filter(|e| e.enabled)
                    .ok_or_else(|| HlError::UnknownNode {
                        node: name.to_string(),
                    })?;
            vec![(
                name.to_string(),
                entry.ssh_host.clone(),
                backend_for_node(entry),
            )]
        }
        None => inv
            .enabled_nodes()
            .map(|(name, e)| (name.to_string(), e.ssh_host.clone(), backend_for_node(e)))
            .collect(),
    };
    let probes = targets.into_iter().map(|(node, host, backend)| async move {
        let result = verify(runner, &host, user, backend).await;
        NodeGrantReport {
            node,
            host,
            backend,
            result,
        }
    });
    Ok(futures::future::join_all(probes).await)
}

/// The JSON shape of a [`verify_nodes`] result, shared by
/// `hlctrl privileges --check -o json` and the `homelab_privileges` MCP tool.
///
/// Errors are rendered by the caller's `render_error`, because that is where
/// a typed error becomes text: the MCP edge passes its error envelope, the CLI
/// its display text. A pattern's [`GrantStatus::Failed`] is converted with
/// `HlError::from` first, so the renderer sees one error type.
pub fn privileges_json(
    user: &str,
    reports: Vec<NodeGrantReport>,
    render_error: impl Fn(&HlError) -> Value,
) -> Value {
    let nodes: Vec<Value> = reports
        .into_iter()
        .map(|r| {
            let backend = r.backend.map(|b| b.to_string());
            match r.result {
                Ok(checks) => {
                    let GrantCounts {
                        granted,
                        not_granted,
                        skipped,
                        failed,
                    } = GrantCounts::of(&checks);
                    let patterns: Vec<Value> = checks
                        .into_iter()
                        .map(|c| {
                            let mut v = json!({
                                "id": c.pattern.id,
                                "command": c.pattern.prefix(),
                                "scope": c.pattern.scope.label(),
                                "status": c.status.code(),
                            });
                            match c.status {
                                GrantStatus::Granted { resolved } => {
                                    v["resolved"] = json!(resolved);
                                }
                                GrantStatus::NotGranted { stderr } => {
                                    v["stderr"] = json!(stderr);
                                }
                                GrantStatus::Skipped { .. } => {}
                                GrantStatus::Failed(e) => {
                                    v["error"] = render_error(&HlError::from(e));
                                }
                                GrantStatus::NoResult => {
                                    v["detail"] = json!(
                                        "the batched probe output holds no result for this pattern"
                                    );
                                }
                            }
                            v
                        })
                        .collect();
                    json!({
                        "node": r.node,
                        "host": r.host,
                        "backend": backend,
                        "status": "checked",
                        "granted": granted,
                        "not_granted": not_granted,
                        "skipped": skipped,
                        "failed": failed,
                        "patterns": patterns,
                    })
                }
                Err(e) => json!({
                    "node": r.node,
                    "host": r.host,
                    "backend": backend,
                    "status": if matches!(e, HlError::Unreachable { .. }) {
                        "unreachable"
                    } else {
                        "error"
                    },
                    "error": render_error(&e),
                }),
            }
        })
        .collect();
    json!({ "user": user, "nodes": nodes })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privileges::ELEVATED_PATTERNS;
    use crate::ssh::{MockSshRunner, SshOutput};

    fn pattern(id: &str) -> &'static ElevatedPattern {
        ELEVATED_PATTERNS
            .iter()
            .find(|p| p.id == id)
            .expect("registered")
    }

    /// The batched output a node would print, one `(id, code, output)` per
    /// in-scope pattern.
    fn batch_output(results: &[(&str, i32, &str)]) -> String {
        results
            .iter()
            .map(|(id, code, out)| format!("{RESULT_BEGIN}{id} {code}\n{out}\n{RESULT_END}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn in_scope(backend: Option<Backend>) -> Vec<&'static ElevatedPattern> {
        sorted_patterns()
            .into_iter()
            .filter(|p| p.scope.applies_to(backend))
            .collect()
    }

    #[test]
    fn probe_lists_the_bare_program_with_shaped_placeholders() {
        assert_eq!(
            probe_cmd(pattern("ZFS_SNAPSHOT")).unwrap().build(),
            "sudo -n -l zfs snapshot pool/hlctrl-probe@deploy-probe"
        );
        assert_eq!(
            probe_cmd(pattern("ZFS_DESTROY")).unwrap().build(),
            "sudo -n -l zfs destroy pool/hlctrl-probe@deploy-probe"
        );
        assert_eq!(
            probe_cmd(pattern("BTRFS_SUBVOLUME_DELETE"))
                .unwrap()
                .build(),
            "sudo -n -l btrfs subvolume delete /hlctrl-privilege-probe"
        );
        assert_eq!(
            probe_cmd(pattern("CHOWN")).unwrap().build(),
            "sudo -n -l chown root:root /hlctrl-privilege-probe"
        );
        // No holes: the exact command line the tooling runs.
        assert_eq!(
            probe_cmd(pattern("BTRFS_FILESYSTEM_SHOW")).unwrap().build(),
            "sudo -n -l btrfs filesystem show --raw"
        );
    }

    /// sudo matches a rule's arguments against the probe's: a rule ending in
    /// a glob needs at least one argument after the fixed words (`*` does not
    /// match none), and a rule without one matches exactly its fixed words.
    /// So a pattern either has no holes — rule and probe are the same exact
    /// command line — or has a value hole the probe fills. A pattern whose
    /// holes are all flags would render a glob its probe could not match.
    #[test]
    fn every_probe_has_the_arguments_its_rule_requires() {
        use crate::privileges::grant::{Platform, rule_command};
        for p in ELEVATED_PATTERNS.iter() {
            let probe = probe_cmd(p).unwrap().build();
            let extra = probe
                .strip_prefix(&format!("{SUDO} {PROBE_FLAGS}{}", p.prefix()))
                .expect("probe starts with the pattern");
            let rule = rule_command(p, Platform::Debian);
            if p.holes.is_empty() {
                assert!(
                    extra.is_empty() && !rule.contains('*'),
                    "{}: probe `{probe}`, rule `{rule}`",
                    p.id
                );
                assert!(rule.ends_with(&format!("/{}", p.prefix())), "{rule}");
            } else {
                assert!(
                    extra.starts_with(' ') && !extra.trim().is_empty(),
                    "{}: rule `{rule}` needs an argument its probe `{probe}` does not send",
                    p.id
                );
            }
        }
    }

    #[test]
    fn every_probe_is_accepted_by_the_registry_check() {
        for p in ELEVATED_PATTERNS.iter() {
            crate::privileges::check_registered(&probe_cmd(p).unwrap().build())
                .unwrap_or_else(|rest| panic!("{}: probe `sudo {rest}` rejected", p.id));
        }
        let all: Vec<_> = ELEVATED_PATTERNS.iter().collect();
        crate::privileges::check_registered(&batch_probe_cmd(&all).unwrap().build())
            .expect("the batch names only registered patterns");
    }

    /// The batch script runs under a real `sh`, with `sudo` replaced by a
    /// stub that exits with the code its first argument names, so the
    /// marker framing and the exit-code capture are checked end to end.
    #[test]
    fn batch_script_frames_each_probe_under_sh() {
        let all: Vec<_> = vec![pattern("CAT"), pattern("CHOWN"), pattern("MKDIR")];
        let script = batch_probe_cmd(&all).unwrap().build();
        let stub = "sudo() { case \"$3\" in cat) echo /usr/bin/cat /x;; \
                    chown) echo 'sudo: a password is required' >&2; return 1;; \
                    *) printf 'line one\\nline two\\n'; return 3;; esac; }; ";
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("{stub}{script}"))
            .output()
            .expect("sh");
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8(out.stdout).expect("utf8");
        let results = parse_batch(&stdout);
        let got: Vec<(&str, i32, &str)> = results
            .iter()
            .map(|r| (r.id, r.code, r.output.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("CAT", 0, "/usr/bin/cat /x"),
                ("CHOWN", 1, "sudo: a password is required"),
                ("MKDIR", 3, "line one\nline two"),
            ]
        );
    }

    #[tokio::test]
    async fn all_granted_in_one_command() {
        let scoped = in_scope(Some(Backend::Zfs));
        let results: Vec<(&str, i32, &str)> =
            scoped.iter().map(|p| (p.id, 0, "/usr/bin/x y")).collect();
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(&batch_output(&results)))]);
        let checks = verify(&mock, "h", "deployer", Some(Backend::Zfs))
            .await
            .expect("reached");
        assert_eq!(checks.len(), ELEVATED_PATTERNS.len());
        for c in &checks {
            match c.pattern.scope {
                Scope::Btrfs => assert!(
                    matches!(
                        c.status,
                        GrantStatus::Skipped {
                            scope: Scope::Btrfs,
                            backend: Some(Backend::Zfs)
                        }
                    ),
                    "{}",
                    c.pattern.id
                ),
                _ => assert!(
                    matches!(&c.status, GrantStatus::Granted { resolved } if resolved == "/usr/bin/x y"),
                    "{}",
                    c.pattern.id
                ),
            }
        }
        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 1, "one remote command per node");
        let (h, u, cmd) = &calls[0];
        assert_eq!((h.as_str(), u.as_str()), ("h", "deployer"));
        assert!(cmd.contains("sudo -n -l zfs snapshot"));
        assert!(
            !cmd.contains("btrfs"),
            "btrfs patterns are not probed on a ZFS node"
        );
    }

    #[tokio::test]
    async fn backend_scopes_the_probe() {
        // btrfs node: no zfs probes.
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);
        let checks = verify(&mock, "h", "deployer", Some(Backend::Btrfs))
            .await
            .expect("reached");
        let cmd = &mock.recorded_calls()[0].2;
        assert!(cmd.contains("btrfs subvolume delete") && !cmd.contains(" zfs "));
        assert!(
            checks
                .iter()
                .filter(|c| c.pattern.scope == Scope::Zfs)
                .all(|c| c.status.code() == "skipped")
        );

        // Neither backend: shared patterns only.
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(""))]);
        let checks = verify(&mock, "h", "deployer", None).await.expect("reached");
        let cmd = &mock.recorded_calls()[0].2;
        assert!(!cmd.contains("btrfs") && !cmd.contains(" zfs "));
        assert!(cmd.contains("sudo -n -l chown"));
        assert_eq!(
            checks
                .iter()
                .filter(|c| c.status.code() == "skipped")
                .count(),
            ELEVATED_PATTERNS
                .iter()
                .filter(|p| p.scope != Scope::Any)
                .count()
        );
    }

    #[tokio::test]
    async fn exit_codes_classify_per_pattern_and_missing_results_fail() {
        let scoped = in_scope(Some(Backend::Zfs));
        let mut results: Vec<(&str, i32, &str)> = vec![
            (scoped[0].id, 1, "sudo: a password is required"),
            (scoped[1].id, 127, "sh: sudo: not found"),
        ];
        // scoped[2] has no result at all.
        results.extend(scoped[3..].iter().map(|p| (p.id, 0, "/usr/bin/x")));
        let mock = MockSshRunner::new(vec![Ok(SshOutput::ok(&batch_output(&results)))]);
        let checks = verify(&mock, "h", "deployer", Some(Backend::Zfs))
            .await
            .expect("reached");
        let status = |id: &str| &checks.iter().find(|c| c.pattern.id == id).unwrap().status;

        assert!(
            matches!(status(scoped[0].id), GrantStatus::NotGranted { stderr } if stderr == "sudo: a password is required")
        );
        assert_eq!(status(scoped[0].id).code(), "not_granted");
        assert!(matches!(
            status(scoped[1].id),
            GrantStatus::Failed(SshError::RemoteExit { code: 127, node, .. }) if node == "h"
        ));
        assert!(matches!(status(scoped[2].id), GrantStatus::NoResult));
        assert_eq!(status(scoped[2].id).code(), "failed");
        assert!(scoped[3..].iter().all(|p| status(p.id).code() == "granted"));
    }

    #[tokio::test]
    async fn transport_failure_is_unreachable_and_other_batch_failures_keep_their_error() {
        let mock = MockSshRunner::new(vec![Err(SshError::Connection {
            node: "h".into(),
            message: "connection refused".into(),
        })]);
        let err = verify(&mock, "h", "deployer", None)
            .await
            .expect_err("unreachable");
        assert!(matches!(err, HlError::Unreachable { ref node, .. } if node == "h"));

        let mock = MockSshRunner::new(vec![Err(SshError::Timeout { node: "h".into() })]);
        let err = verify(&mock, "h", "deployer", None)
            .await
            .expect_err("unreachable");
        assert!(matches!(err, HlError::Unreachable { .. }));

        let mock = MockSshRunner::new(vec![Err(SshError::Signaled { node: "h".into() })]);
        let err = verify(&mock, "h", "deployer", None)
            .await
            .expect_err("signaled");
        assert!(matches!(err, HlError::Ssh(SshError::Signaled { .. })));
    }

    const INVENTORY: &str = "nodes:\n  \
        charlie:\n    ssh_host: charlie.lan\n    ssh_user: deployer\n    filesystem: btrfs\n    enabled: true\n  \
        off:\n    ssh_host: off.lan\n    ssh_user: deployer\n    enabled: false\n";

    #[tokio::test]
    async fn verify_nodes_skips_disabled_and_resolves_host_and_backend() {
        let inv = Inventory::from_str(INVENTORY).expect("inventory");
        let mock = MockSshRunner::new(vec![Err(SshError::Timeout {
            node: "charlie.lan".into(),
        })]);
        let reports = verify_nodes(&mock, &inv, "deployer", None)
            .await
            .expect("targets");
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].node, "charlie");
        assert_eq!(reports[0].host, "charlie.lan");
        assert_eq!(reports[0].backend, Some(Backend::Btrfs));
        assert!(matches!(
            reports[0].result,
            Err(HlError::Unreachable { .. })
        ));
        let (host, _, cmd) = &mock.recorded_calls()[0];
        assert_eq!(host, "charlie.lan");
        assert!(!cmd.contains(" zfs "), "btrfs node: no zfs probes");
    }

    #[tokio::test]
    async fn verify_nodes_rejects_an_unknown_or_disabled_node() {
        let inv = Inventory::from_str(INVENTORY).expect("inventory");
        let mock = MockSshRunner::new(vec![]);
        for name in ["off", "nope", "charlie.lan"] {
            let err = verify_nodes(&mock, &inv, "deployer", Some(name))
                .await
                .expect_err("rejected");
            assert!(matches!(err, HlError::UnknownNode { ref node } if node == name));
        }
        assert!(mock.recorded_calls().is_empty());
    }

    #[test]
    fn privileges_json_reports_each_status_through_the_renderer() {
        let p = pattern("CHOWN");
        let z = pattern("ZFS_DESTROY");
        let reports = vec![
            NodeGrantReport {
                node: "charlie".into(),
                host: "charlie.lan".into(),
                backend: Some(Backend::Btrfs),
                result: Ok(vec![
                    GrantCheck {
                        pattern: p,
                        status: GrantStatus::Granted {
                            resolved: "/usr/bin/x y".into(),
                        },
                    },
                    GrantCheck {
                        pattern: p,
                        status: GrantStatus::NotGranted {
                            stderr: "denied".into(),
                        },
                    },
                    GrantCheck {
                        pattern: p,
                        status: GrantStatus::Failed(SshError::RemoteExit {
                            node: "charlie.lan".into(),
                            code: 127,
                            stderr: "not found".into(),
                        }),
                    },
                    GrantCheck {
                        pattern: z,
                        status: GrantStatus::Skipped {
                            scope: Scope::Zfs,
                            backend: Some(Backend::Btrfs),
                        },
                    },
                ]),
            },
            NodeGrantReport {
                node: "delta".into(),
                host: "delta.lan".into(),
                backend: None,
                result: Err(HlError::Unreachable {
                    node: "delta.lan".into(),
                    message: "refused".into(),
                }),
            },
        ];
        let v = privileges_json("deployer", reports, |e| json!(format!("R:{e}")));
        assert_eq!(v["user"], "deployer");
        let charlie = &v["nodes"][0];
        assert_eq!(charlie["status"], "checked");
        assert_eq!(charlie["backend"], "btrfs");
        assert_eq!(charlie["granted"], 1);
        assert_eq!(charlie["not_granted"], 1);
        assert_eq!(charlie["failed"], 1);
        assert_eq!(charlie["skipped"], 1);
        assert_eq!(charlie["patterns"][0]["resolved"], "/usr/bin/x y");
        assert_eq!(charlie["patterns"][0]["scope"], "any");
        assert_eq!(charlie["patterns"][1]["stderr"], "denied");
        assert_eq!(charlie["patterns"][2]["status"], "failed");
        assert!(
            charlie["patterns"][2]["error"]
                .as_str()
                .is_some_and(|s| s.starts_with("R:ssh:"))
        );
        assert_eq!(charlie["patterns"][3]["status"], "skipped");
        assert_eq!(charlie["patterns"][3]["scope"], "zfs");
        let delta = &v["nodes"][1];
        assert_eq!(delta["status"], "unreachable");
        assert_eq!(delta["backend"], Value::Null);
        assert!(
            delta["error"]
                .as_str()
                .is_some_and(|s| s.starts_with("R:unreachable"))
        );
    }
}
