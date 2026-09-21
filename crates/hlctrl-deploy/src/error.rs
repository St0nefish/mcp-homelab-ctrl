use std::io;

#[derive(Debug, thiserror::Error)]
pub enum DeployError {
    /// Structured SSH error — preserves the full `SshError` variant chain.
    #[error("SSH: {0}")]
    Ssh(#[from] hlctrl_core::error::SshError),

    #[error("Docker: {0}")]
    Docker(String),

    #[error("ZFS: {0}")]
    Zfs(String),

    #[error("Btrfs: {0}")]
    Btrfs(String),

    #[error("Config: {0}")]
    Config(#[from] ConfigError),

    #[error("Validation: {0}")]
    Validation(String),

    /// Free-form deployment-phase error (non-HlCore).
    #[error("Deployment: {0}")]
    Deployment(String),

    /// Structured hlctrl-core error — preserves the full `HlError` variant chain.
    #[error("Core: {0}")]
    Core(#[from] hlctrl_core::error::HlError),

    /// Deploy-mutex acquisition failed.  Carries the underlying `HlError` so the
    /// real cause (lock held, SSH transport failure, remote command exit) stays
    /// inspectable, while naming the phase that failed.  Deliberately not
    /// `#[from]`: only the lock-acquire call site should produce it.
    #[error("Deploy lock: {0}")]
    Lock(#[source] hlctrl_core::error::HlError),

    #[error("Git: {0}")]
    Git(String),

    #[error("Gitea: {0}")]
    Gitea(String),

    #[error("IO: {0}")]
    Io(#[from] io::Error),

    #[error("Operation not supported: {0}")]
    NotSupported(String),

    /// Rollback was not attempted because no recovery mechanism is configured
    /// (no filesystem snapshots and no Gitea credentials).
    #[error("Rollback not configured: {0}")]
    RollbackNotConfigured(String),

    /// A filesystem path-guard check refused the operation (nothing
    /// allow-lists the target, a block entry covers it, or it is a
    /// dockerd-owned dataset).
    #[error("Denied: {0}")]
    Denied(String),

    /// A filesystem-layer failure that carries more than a flat message: an
    /// added context plus its `#[source]` cause (`FsError::ZfsOp` /
    /// `BtrfsOp`), or the per-item failures of a multi-item operation
    /// (`FsError::ZfsMulti` / `BtrfsMulti`).
    ///
    /// Kept as the whole `FsError` rather than flattened into `Zfs`/`Btrfs`,
    /// so the typed cause — an `SshError`, or one per failed item — is still
    /// reachable down the `source()` chain instead of only as prose. `Display`
    /// delegates to the `FsError`, which already renders `ZFS: …` / `Btrfs: …`,
    /// so the operator-facing text is the same as the flat variants produced
    /// before.
    #[error("{0}")]
    Fs(#[source] hlctrl_core::fs::error::FsError),
}

/// Maps `hlctrl_core::fs::error::FsError` onto `DeployError` variant-to-variant
/// where a corresponding variant exists (`Zfs`, `Btrfs`, `NotSupported`,
/// `Denied`, `Ssh`), so error text and variant matching in existing tests
/// stay unchanged as backend code relocates into `hlctrl-core::fs`.
/// `FsError::NotFound` and `FsError::Parse` have no dedicated `DeployError`
/// counterpart; they fall back to `DeployError::Deployment`, preserving
/// their own display text as the message.
///
/// The structured variants — `ZfsOp`/`BtrfsOp` (context + `SshError` cause)
/// and `ZfsMulti`/`BtrfsMulti` (one cause per failed item) — go to
/// `DeployError::Fs` **whole**. Flattening them into `Zfs(String)`/
/// `Btrfs(String)` would render identical text and throw the typed causes
/// away, which is exactly the lossy-too-early conversion `CLAUDE.md`'s *Errors
/// Keep Their Structure* forbids; `DeployError::Fs` renders the same text and
/// keeps `source()` walking down to the `SshError`.
impl From<hlctrl_core::fs::error::FsError> for DeployError {
    fn from(e: hlctrl_core::fs::error::FsError) -> Self {
        use hlctrl_core::fs::error::FsError;
        match e {
            FsError::Zfs(msg) => DeployError::Zfs(msg),
            FsError::Btrfs(msg) => DeployError::Btrfs(msg),
            FsError::NotSupported(msg) => DeployError::NotSupported(msg),
            FsError::Denied(msg) => DeployError::Denied(msg),
            FsError::Ssh(ssh) => DeployError::Ssh(ssh),
            other @ (FsError::NotFound(_) | FsError::Parse(_)) => {
                DeployError::Deployment(other.to_string())
            }
            structured @ (FsError::ZfsOp { .. }
            | FsError::BtrfsOp { .. }
            | FsError::ZfsMulti { .. }
            | FsError::BtrfsMulti { .. }) => DeployError::Fs(structured),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("Config file not found: {0}")]
    NotFound(String),

    #[error("Config parse error: {0}")]
    Parse(String),

    #[error("Config validation error: {0}")]
    Validation(String),
}

pub type Result<T> = std::result::Result<T, DeployError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deploy_error_docker_display() {
        let e = DeployError::Docker("msg".into());
        assert!(e.to_string().contains("Docker"));
    }

    #[test]
    fn test_deploy_error_zfs_display() {
        let e = DeployError::Zfs("msg".into());
        assert!(e.to_string().contains("ZFS"));
    }

    #[test]
    fn test_deploy_error_btrfs_display() {
        let e = DeployError::Btrfs("msg".into());
        assert!(e.to_string().contains("Btrfs"));
    }

    #[test]
    fn test_deploy_error_validation_display() {
        let e = DeployError::Validation("msg".into());
        assert!(e.to_string().contains("Validation"));
    }

    #[test]
    fn test_deploy_error_git_display() {
        let e = DeployError::Git("msg".into());
        assert!(e.to_string().contains("Git"));
    }

    #[test]
    fn test_deploy_error_gitea_display() {
        let e = DeployError::Gitea("msg".into());
        assert!(e.to_string().contains("Gitea"));
    }

    #[test]
    fn test_deploy_error_not_supported_display() {
        let e = DeployError::NotSupported("rollback".into());
        let msg = e.to_string();
        assert!(
            msg.contains("not supported") || msg.contains("Operation not supported"),
            "NotSupported display should mention 'not supported': {msg}"
        );
        assert!(
            msg.contains("rollback"),
            "should include the message: {msg}"
        );
    }

    #[test]
    fn test_from_hlerror() {
        let hl = hlctrl_core::error::HlError::ReasonRequired;
        let de: DeployError = hl.into();
        assert!(
            matches!(de, DeployError::Core(_)),
            "HlError should convert to DeployError::Core (structural chain preserved)"
        );
    }

    #[test]
    fn test_from_ssherror() {
        let ssh = hlctrl_core::error::SshError::Quote("bad char".into());
        let de: DeployError = ssh.into();
        assert!(
            matches!(de, DeployError::Ssh(_)),
            "SshError should convert to DeployError::Ssh"
        );
    }

    #[test]
    fn test_deploy_error_denied_display() {
        let e = DeployError::Denied("not allow-listed".into());
        assert!(e.to_string().contains("Denied"), "got: {e}");
        assert!(e.to_string().contains("not allow-listed"), "got: {e}");
    }

    // ---- From<FsError> for DeployError: variant-to-variant, text-identical ----

    use hlctrl_core::fs::error::FsError;

    #[test]
    fn fs_zfs_matches_deploy_zfs_text_and_variant() {
        let msg = "dataset tank/foo not found";
        let from_fs: DeployError = FsError::Zfs(msg.into()).into();
        let native = DeployError::Zfs(msg.into());
        assert_eq!(from_fs.to_string(), native.to_string());
        assert!(matches!(from_fs, DeployError::Zfs(_)));
    }

    #[test]
    fn fs_btrfs_matches_deploy_btrfs_text_and_variant() {
        let msg = "subvolume missing";
        let from_fs: DeployError = FsError::Btrfs(msg.into()).into();
        let native = DeployError::Btrfs(msg.into());
        assert_eq!(from_fs.to_string(), native.to_string());
        assert!(matches!(from_fs, DeployError::Btrfs(_)));
    }

    #[test]
    fn fs_not_supported_matches_deploy_not_supported_text_and_variant() {
        let msg = "rollback";
        let from_fs: DeployError = FsError::NotSupported(msg.into()).into();
        let native = DeployError::NotSupported(msg.into());
        assert_eq!(from_fs.to_string(), native.to_string());
        assert!(matches!(from_fs, DeployError::NotSupported(_)));
    }

    #[test]
    fn fs_denied_matches_deploy_denied_text_and_variant() {
        let msg = "docker/system/<hash> dataset";
        let from_fs: DeployError = FsError::Denied(msg.into()).into();
        let native = DeployError::Denied(msg.into());
        assert_eq!(from_fs.to_string(), native.to_string());
        assert!(matches!(from_fs, DeployError::Denied(_)));
    }

    #[test]
    fn fs_not_found_and_parse_fall_back_to_deployment() {
        let from_not_found: DeployError = FsError::NotFound("tank/missing".into()).into();
        assert!(matches!(from_not_found, DeployError::Deployment(_)));
        assert!(from_not_found.to_string().contains("tank/missing"));

        let from_parse: DeployError = FsError::Parse("bad output".into()).into();
        assert!(matches!(from_parse, DeployError::Deployment(_)));
        assert!(from_parse.to_string().contains("bad output"));
    }

    #[test]
    fn fs_ssh_source_classification_preserved() {
        // The distinction between "never reached the node" and "command ran
        // and failed" must survive FsError -> DeployError just as it does
        // for a bare SshError -> DeployError, since both land in the same
        // `DeployError::Ssh(SshError)` variant carrying the same source.
        let fs_err = FsError::Ssh(hlctrl_core::error::SshError::Connection {
            node: "charlie".into(),
            message: "refused".into(),
        });
        let de: DeployError = fs_err.into();
        match &de {
            DeployError::Ssh(hlctrl_core::error::SshError::Connection { node, message }) => {
                assert_eq!(node, "charlie");
                assert_eq!(message, "refused");
            }
            other => panic!("expected DeployError::Ssh(Connection); got: {other:?}"),
        }

        let fs_err = FsError::Ssh(hlctrl_core::error::SshError::RemoteExit {
            node: "charlie".into(),
            code: 1,
            stderr: "denied".into(),
        });
        let de: DeployError = fs_err.into();
        assert!(
            matches!(
                de,
                DeployError::Ssh(hlctrl_core::error::SshError::RemoteExit { .. })
            ),
            "got: {de:?}"
        );
    }

    // ---- contextual/multi FsError variants keep their causes -----------------

    /// The contextual variants render exactly what the flattened
    /// `DeployError::Zfs(format!("{context}: {e}"))` rendered, *and* keep the
    /// `SshError` reachable down the `source()` chain.
    #[test]
    fn fs_zfs_op_keeps_text_and_leaves_the_cause_reachable() {
        use std::error::Error as _;

        let cause = hlctrl_core::error::SshError::Connection {
            node: "charlie".into(),
            message: "connection refused".into(),
        };
        let flattened = DeployError::Zfs(format!("Failed to create dataset tank/app: {cause}"));
        let de: DeployError = FsError::zfs_op("Failed to create dataset tank/app", cause).into();

        assert_eq!(de.to_string(), flattened.to_string());
        assert!(matches!(de, DeployError::Fs(_)), "got: {de:?}");

        // source() -> FsError -> SshError: the transport cause is a typed
        // value again, not a substring of a sentence.
        let fs = de.source().expect("FsError must be the source");
        let ssh = fs.source().expect("SshError must be the FsError's source");
        assert!(ssh.to_string().contains("connection failed"), "got: {ssh}");
        match &de {
            DeployError::Fs(fs_err) => assert!(
                matches!(
                    fs_err.ssh_source(),
                    Some(hlctrl_core::error::SshError::Connection { .. })
                ),
                "got: {:?}",
                fs_err.ssh_source()
            ),
            other => panic!("expected DeployError::Fs; got: {other:?}"),
        }
    }

    #[test]
    fn fs_btrfs_op_keeps_text_and_leaves_the_cause_reachable() {
        let cause = hlctrl_core::error::SshError::RemoteExit {
            node: "charlie".into(),
            code: 1,
            stderr: "no space left".into(),
        };
        let flattened = DeployError::Btrfs(format!("chown failed for /data/app: {cause}"));
        let de: DeployError = FsError::btrfs_op("chown failed for /data/app", cause).into();
        assert_eq!(de.to_string(), flattened.to_string());
        match &de {
            DeployError::Fs(fs_err) => assert!(
                matches!(
                    fs_err.ssh_source(),
                    Some(hlctrl_core::error::SshError::RemoteExit { .. })
                ),
                "got: {:?}",
                fs_err.ssh_source()
            ),
            other => panic!("expected DeployError::Fs; got: {other:?}"),
        }
    }

    /// A multi-item failure keeps one cause per item across the boundary —
    /// `classify_snapshot_cleanup` renders it, but a caller can still ask
    /// which snapshot failed and why.
    #[test]
    fn fs_multi_keeps_every_item_across_the_boundary() {
        use hlctrl_core::fs::error::FsFailure;

        let fs_err = FsError::ZfsMulti {
            summary: "snapshot cleanup: 2 destroy(s) failed (deleted 0 successfully)".into(),
            failures: vec![
                FsFailure::new(
                    "destroy snapshot pool/a@deploy-x",
                    hlctrl_core::error::SshError::RemoteExit {
                        node: "charlie".into(),
                        code: 1,
                        stderr: "dataset is busy".into(),
                    },
                ),
                FsFailure::new(
                    "destroy snapshot pool/b@deploy-y",
                    hlctrl_core::error::SshError::Connection {
                        node: "charlie".into(),
                        message: "connection refused".into(),
                    },
                ),
            ],
        };
        let de: DeployError = fs_err.into();
        match &de {
            DeployError::Fs(fs_err) => {
                let failures = fs_err.failures();
                assert_eq!(failures.len(), 2);
                assert_eq!(failures[0].context, "destroy snapshot pool/a@deploy-x");
                assert!(
                    matches!(
                        failures[1].ssh_cause(),
                        Some(hlctrl_core::error::SshError::Connection { .. })
                    ),
                    "the second item's transport cause must survive"
                );
            }
            other => panic!("expected DeployError::Fs; got: {other:?}"),
        }
        let text = de.to_string();
        assert!(text.contains("dataset is busy"), "got: {text}");
        assert!(text.contains("connection refused"), "got: {text}");
    }
}
