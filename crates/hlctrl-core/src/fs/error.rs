//! Filesystem-layer error type.
//!
//! `FsError` is the error type for the `hlctrl_core::fs` module family
//! (guard, path, backends, destroy). Its `#[error(...)]` display strings are
//! operator-facing text and are asserted on by tests.
//!
//! # Errors keep their structure
//!
//! `CLAUDE.md`'s *Errors Keep Their Structure* rule governs this module: a
//! typed error is flattened to a string only at the edge that shows it to a
//! human, and **context is added, not substituted**. Four shapes implement
//! that here:
//!
//! - [`FsError::Ssh`] — a bare transport failure with nothing useful to add.
//!   It carries the structured [`SshError`](crate::error::SshError), so the
//!   connection-vs-remote-exit classification that callers rely on survives
//!   the conversion into `HlError` unchanged.
//! - [`FsError::ZfsOp`] / [`FsError::BtrfsOp`] — a failure that *does* have
//!   something to add ("Failed to create dataset tank/app"). The context goes
//!   in `context` and the cause stays in `source`. `Display` renders
//!   `ZFS: {context}: {source}`, byte-identical to the
//!   `FsError::Zfs(format!("{context}: {e}"))` these replaced, so no
//!   operator-facing text changed — but the cause is a typed value again
//!   rather than prose, and `From<FsError> for HlError` classifies on it.
//! - [`FsError::ZfsMulti`] / [`FsError::BtrfsMulti`] — one operation over many
//!   items where several items failed (snapshot cleanup, multi-dataset
//!   rollback). Each item keeps its own context and its own typed cause in an
//!   [`FsFailure`]; the joined, indented list is produced by `Display`, not
//!   stored, so the per-item structure is never traded away for the prose.
//! - [`FsError::Zfs`] / [`FsError::Btrfs`] — the remaining flat form, for
//!   failures with no typed cause to keep: a consistency check this layer ran
//!   itself, or a non-zero exit delivered as `Ok(SshOutput)`.

use crate::error::{SshError, error_chain};

#[derive(Debug, thiserror::Error)]
pub enum FsError {
    /// A ZFS failure with no typed cause — a check this layer performed
    /// itself, or a non-zero exit code delivered as `Ok(SshOutput)`.
    #[error("ZFS: {0}")]
    Zfs(String),

    /// A btrfs failure with no typed cause. See [`FsError::Zfs`].
    #[error("Btrfs: {0}")]
    Btrfs(String),

    /// A ZFS command that failed at the transport: `context` names what was
    /// being attempted, `source` is the preserved [`SshError`].
    ///
    /// `Display` is `ZFS: {context}: {source}` — the same text the flattened
    /// `FsError::Zfs(format!("{context}: {e}"))` produced — while
    /// [`std::error::Error::source`] and [`FsError::ssh_source`] still hand a
    /// caller the typed cause. `From<FsError> for HlError` classifies on that
    /// cause, so a `Connection`/`Timeout` nested here still reports as
    /// `unreachable`.
    #[error("ZFS: {context}: {source}")]
    ZfsOp {
        context: String,
        #[source]
        source: SshError,
    },

    /// The btrfs counterpart of [`FsError::ZfsOp`].
    #[error("Btrfs: {context}: {source}")]
    BtrfsOp {
        context: String,
        #[source]
        source: SshError,
    },

    /// A node-helper call (`hlctrl-priv`) that failed: `context` names what
    /// was being attempted ("snapshot tank/app"), `source` is the client's
    /// [`HlError`](crate::error::HlError) kept whole — a helper error with its
    /// kind and data, or a transport failure (§4.5 of
    /// `docs/decisions/node-privileged-helper.md`). `label` is `ZFS` or
    /// `Btrfs`.
    ///
    /// `From<FsError> for HlError` classifies on the cause and adds the
    /// context to it: an `unreachable` cause stays `unreachable`, a
    /// `not_found` stays `not_found`, a helper error keeps its kind and data.
    #[error("{label}: {context}: {source}")]
    Helper {
        label: &'static str,
        context: String,
        #[source]
        source: Box<crate::error::HlError>,
    },

    /// Several items of one multi-item ZFS operation failed.
    ///
    /// `summary` is the operation-level headline ("snapshot cleanup: 2
    /// destroy(s) failed (deleted 1 successfully)"); `failures` keeps one
    /// [`FsFailure`] per item, each with its own context and its own typed
    /// cause. A caller can ask *which* snapshot failed and *why* without
    /// parsing the rendered list.
    #[error("ZFS: {}", render_multi(.summary, .failures))]
    ZfsMulti {
        summary: String,
        failures: Vec<FsFailure>,
    },

    /// The btrfs counterpart of [`FsError::ZfsMulti`].
    #[error("Btrfs: {}", render_multi(.summary, .failures))]
    BtrfsMulti {
        summary: String,
        failures: Vec<FsFailure>,
    },

    #[error("Operation not supported: {0}")]
    NotSupported(String),

    /// A path-guard check refused the operation (nothing allow-lists the
    /// target, a block entry covers it, or it is a dockerd-owned dataset).
    /// Distinct from
    /// `NotSupported`: the operation is possible in general, but this
    /// specific target is structurally unreachable.
    #[error("Denied: {0}")]
    Denied(String),

    /// The named dataset/subvolume/snapshot does not exist.
    #[error("Not found: {0}")]
    NotFound(String),

    /// Failed to parse backend tool output (`zfs list` / `btrfs subvolume
    /// show` etc.).
    #[error("Parse: {0}")]
    Parse(String),

    /// Structured SSH error — preserves the full `SshError` variant chain,
    /// same as `HlError::Ssh`.
    #[error("SSH: {0}")]
    Ssh(#[from] SshError),
}

impl FsError {
    /// Attach `context` to a ZFS transport failure without discarding it.
    pub fn zfs_op(context: impl Into<String>, source: SshError) -> Self {
        FsError::ZfsOp {
            context: context.into(),
            source,
        }
    }

    /// Attach `context` to a btrfs transport failure without discarding it.
    pub fn btrfs_op(context: impl Into<String>, source: SshError) -> Self {
        FsError::BtrfsOp {
            context: context.into(),
            source,
        }
    }

    /// Attach `context` to a failed ZFS helper call without discarding it.
    pub fn zfs_call(context: impl Into<String>, source: crate::error::HlError) -> Self {
        FsError::Helper {
            label: "ZFS",
            context: context.into(),
            source: Box::new(source),
        }
    }

    /// Attach `context` to a failed btrfs helper call without discarding it.
    pub fn btrfs_call(context: impl Into<String>, source: crate::error::HlError) -> Self {
        FsError::Helper {
            label: "Btrfs",
            context: context.into(),
            source: Box::new(source),
        }
    }

    /// The typed transport cause, when this error has exactly one.
    ///
    /// The `Multi` variants deliberately answer `None`: they have one cause
    /// *per item*, reachable through [`FsError::failures`], and collapsing
    /// several causes into one is the lossy step this type exists to avoid.
    pub fn ssh_source(&self) -> Option<&SshError> {
        match self {
            FsError::Ssh(e) => Some(e),
            FsError::ZfsOp { source, .. } | FsError::BtrfsOp { source, .. } => Some(source),
            _ => None,
        }
    }

    /// The per-item failures of a `Multi` variant; empty for every other one.
    pub fn failures(&self) -> &[FsFailure] {
        match self {
            FsError::ZfsMulti { failures, .. } | FsError::BtrfsMulti { failures, .. } => failures,
            _ => &[],
        }
    }
}

/// One failed item of a multi-item filesystem operation.
///
/// `context` names the item ("destroy snapshot pool/app@deploy-x"); `cause`
/// keeps the typed reason it failed. `Display` is what joins the two, so a
/// caller inspecting `cause` sees the same structure the backend had.
#[derive(Debug)]
pub struct FsFailure {
    pub context: String,
    pub cause: FsCause,
}

impl FsFailure {
    pub fn new(context: impl Into<String>, cause: impl Into<FsCause>) -> Self {
        FsFailure {
            context: context.into(),
            cause: cause.into(),
        }
    }

    /// The typed transport cause of this item, if it had one.
    pub fn ssh_cause(&self) -> Option<&SshError> {
        match &self.cause {
            FsCause::Ssh(e) => Some(e),
            _ => None,
        }
    }
}

impl std::fmt::Display for FsFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.cause {
            // A remote exit renders compactly: the node is already fixed by
            // the operation the caller asked for, and this is the form these
            // per-item messages have always taken.
            FsCause::Ssh(SshError::RemoteExit { code, stderr, .. })
            | FsCause::Exit { code, stderr } => {
                write!(f, "{} (exit {code}): {stderr}", self.context)
            }
            // The cause's own `source()` chain is rendered too: a connection
            // failure's `Display` is only the transport's outer text, and the
            // ssh reason behind it would otherwise be lost in the joined list.
            other => write!(f, "{}: {}", self.context, error_chain(other)),
        }
    }
}

/// Why one item of a multi-item operation failed.
#[derive(Debug, thiserror::Error)]
pub enum FsCause {
    /// A transport failure, kept whole.
    #[error("{0}")]
    Ssh(#[source] SshError),
    /// A filesystem-layer failure (a guard refusal, a parse error) that
    /// already carries its own structure.
    #[error("{0}")]
    Fs(#[source] Box<FsError>),
    /// A remote command that ran and returned a non-zero exit code through
    /// `Ok(SshOutput)`. There is no `SshError` to keep, so the two fields that
    /// carry the information are kept instead of a sentence about them.
    #[error("exit {code}: {stderr}")]
    Exit { code: i32, stderr: String },
}

impl From<SshError> for FsCause {
    fn from(e: SshError) -> Self {
        FsCause::Ssh(e)
    }
}

impl From<FsError> for FsCause {
    fn from(e: FsError) -> Self {
        FsCause::Fs(Box::new(e))
    }
}

/// A rejected path is a refusal to act on a caller-named target, which is what
/// [`FsError::Denied`] means — not [`FsError::Parse`], which is reserved for
/// mis-parsing a *backend tool's* output.
impl From<crate::fs::path::PathError> for FsError {
    fn from(e: crate::fs::path::PathError) -> Self {
        FsError::Denied(e.to_string())
    }
}

/// Render a `Multi` variant's body: the summary, then one indented line per
/// failed item. A function rather than stored text, so the per-item causes
/// stay structured in the error and become prose only here, at `Display`.
fn render_multi(summary: &str, failures: &[FsFailure]) -> String {
    let mut out = String::with_capacity(summary.len() + failures.len() * 64);
    out.push_str(summary);
    out.push(':');
    for failure in failures {
        out.push_str("\n  ");
        out.push_str(&failure.to_string());
    }
    out
}

pub type Result<T> = std::result::Result<T, FsError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zfs_display() {
        let e = FsError::Zfs("msg".into());
        assert_eq!(e.to_string(), "ZFS: msg");
    }

    #[test]
    fn btrfs_display() {
        let e = FsError::Btrfs("msg".into());
        assert_eq!(e.to_string(), "Btrfs: msg");
    }

    #[test]
    fn not_supported_display() {
        let e = FsError::NotSupported("rollback".into());
        assert_eq!(e.to_string(), "Operation not supported: rollback");
    }

    #[test]
    fn denied_display() {
        let e = FsError::Denied("not allow-listed".into());
        assert_eq!(e.to_string(), "Denied: not allow-listed");
    }

    #[test]
    fn not_found_display() {
        let e = FsError::NotFound("tank/missing".into());
        assert_eq!(e.to_string(), "Not found: tank/missing");
    }

    #[test]
    fn parse_display() {
        let e = FsError::Parse("bad output".into());
        assert_eq!(e.to_string(), "Parse: bad output");
    }

    #[test]
    fn ssh_from() {
        let ssh = SshError::Quote("bad char".into());
        let e: FsError = ssh.into();
        assert!(matches!(e, FsError::Ssh(SshError::Quote(_))), "got: {e:?}");
    }

    // ---- contextual variants ----------------------------------------------

    /// The point of `ZfsOp`: the rendered text is exactly what the flattened
    /// `FsError::Zfs(format!("{context}: {e}"))` produced, so no
    /// operator-facing message changed — but the cause is still typed.
    #[test]
    fn zfs_op_display_matches_the_flattened_form_it_replaced() {
        let cause = SshError::connection("charlie", "connection refused");
        let flattened = FsError::Zfs(format!("Failed to create dataset tank/app: {cause}"));
        let structured = FsError::zfs_op("Failed to create dataset tank/app", cause);
        assert_eq!(structured.to_string(), flattened.to_string());
        assert_eq!(
            structured.to_string(),
            "ZFS: Failed to create dataset tank/app: connection failed (node charlie): connection refused"
        );
    }

    #[test]
    fn btrfs_op_display_matches_the_flattened_form_it_replaced() {
        let cause = SshError::RemoteExit {
            node: "charlie".into(),
            code: 1,
            stderr: "no space left".into(),
        };
        let flattened = FsError::Btrfs(format!("Failed to create subvolume /data/app: {cause}"));
        let structured = FsError::btrfs_op("Failed to create subvolume /data/app", cause);
        assert_eq!(structured.to_string(), flattened.to_string());
    }

    /// Context is *added*, not substituted: `source()` still hands back the
    /// `SshError` the transport produced.
    #[test]
    fn zfs_op_keeps_the_cause_as_a_source() {
        let e = FsError::zfs_op(
            "Failed to create dataset tank/app",
            SshError::Timeout {
                node: "charlie".into(),
            },
        );
        let source = std::error::Error::source(&e).expect("the cause must survive as a source");
        assert!(source.to_string().contains("timed out"), "got: {source}");
        assert!(
            matches!(e.ssh_source(), Some(SshError::Timeout { .. })),
            "got: {:?}",
            e.ssh_source()
        );
    }

    #[test]
    fn btrfs_op_keeps_the_cause_as_a_source() {
        let e = FsError::btrfs_op(
            "chown failed for /data/app",
            SshError::Signaled {
                node: "charlie".into(),
            },
        );
        assert!(
            matches!(e.ssh_source(), Some(SshError::Signaled { .. })),
            "got: {:?}",
            e.ssh_source()
        );
        assert!(std::error::Error::source(&e).is_some());
    }

    // ---- multi-item variants ----------------------------------------------

    #[test]
    fn multi_renders_summary_then_one_indented_line_per_item() {
        let e = FsError::ZfsMulti {
            summary: "snapshot cleanup: 2 destroy(s) failed (deleted 1 successfully)".into(),
            failures: vec![
                FsFailure::new(
                    "destroy snapshot pool/a@deploy-x",
                    SshError::RemoteExit {
                        node: "charlie".into(),
                        code: 1,
                        stderr: "dataset is busy".into(),
                    },
                ),
                FsFailure::new(
                    "destroy snapshot pool/b@deploy-y",
                    FsError::Denied("not allow-listed".into()),
                ),
            ],
        };
        assert_eq!(
            e.to_string(),
            "ZFS: snapshot cleanup: 2 destroy(s) failed (deleted 1 successfully):\n  \
             destroy snapshot pool/a@deploy-x (exit 1): dataset is busy\n  \
             destroy snapshot pool/b@deploy-y: Denied: not allow-listed"
        );
    }

    /// A connection failure's own cause (ssh's reason) reaches the rendered
    /// per-item line, not only the transport's outer text.
    #[test]
    fn multi_renders_the_cause_behind_a_connection_failure() {
        let e = FsError::ZfsMulti {
            summary: "snapshot cleanup: 1 destroy(s) failed (deleted 0 successfully)".into(),
            failures: vec![FsFailure::new(
                "destroy snapshot pool/a@deploy-x",
                SshError::Connection {
                    node: "charlie".into(),
                    message: "failed to connect to the remote host".into(),
                    source: Some(Box::<dyn std::error::Error + Send + Sync>::from(
                        "Connection refused",
                    )),
                },
            )],
        };
        assert_eq!(
            e.to_string(),
            "ZFS: snapshot cleanup: 1 destroy(s) failed (deleted 0 successfully):\n  \
             destroy snapshot pool/a@deploy-x: connection failed (node charlie): \
             failed to connect to the remote host: Connection refused"
        );
    }

    /// Per-item causes stay typed: a caller can ask which snapshot failed and
    /// why without parsing the rendered list.
    #[test]
    fn multi_keeps_each_items_cause_inspectable() {
        let e = FsError::BtrfsMulti {
            summary: "Btrfs cleanup: 2 snapshot deletion(s) failed (deleted 0 successfully)".into(),
            failures: vec![
                FsFailure::new(
                    "/data/app/.snapshots/deploy-x",
                    SshError::connection("charlie", "refused"),
                ),
                FsFailure::new(
                    "/data/app/.snapshots/deploy-y",
                    FsCause::Exit {
                        code: 32,
                        stderr: "Directory not empty".into(),
                    },
                ),
            ],
        };
        let failures = e.failures();
        assert_eq!(failures.len(), 2);
        assert!(
            matches!(failures[0].ssh_cause(), Some(SshError::Connection { .. })),
            "the first item's transport cause must survive"
        );
        assert!(failures[1].ssh_cause().is_none());
        assert!(
            matches!(failures[1].cause, FsCause::Exit { code: 32, .. }),
            "got: {:?}",
            failures[1].cause
        );
        // One cause per item, so there is no single `ssh_source` to answer.
        assert!(e.ssh_source().is_none());
    }

    #[test]
    fn exit_cause_renders_like_a_remote_exit() {
        let from_exit = FsFailure::new(
            "destroy snapshot pool/a@x",
            FsCause::Exit {
                code: 1,
                stderr: "dataset is busy".into(),
            },
        );
        let from_ssh = FsFailure::new(
            "destroy snapshot pool/a@x",
            SshError::RemoteExit {
                node: "charlie".into(),
                code: 1,
                stderr: "dataset is busy".into(),
            },
        );
        assert_eq!(from_exit.to_string(), from_ssh.to_string());
        assert_eq!(
            from_exit.to_string(),
            "destroy snapshot pool/a@x (exit 1): dataset is busy"
        );
    }

    #[test]
    fn failures_is_empty_for_non_multi_variants() {
        assert!(FsError::Zfs("x".into()).failures().is_empty());
        assert!(
            FsError::zfs_op(
                "x",
                SshError::Timeout {
                    node: "charlie".into()
                }
            )
            .failures()
            .is_empty()
        );
    }
}
