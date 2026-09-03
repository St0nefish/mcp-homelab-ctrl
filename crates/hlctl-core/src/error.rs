//! Error types for homelab-ctl.
//!
//! The variant names in `#[error("...")]` strings are the TOOLS.md contract:
//! `not_found`, `ambiguous`, `unreachable`, `write_locked`, `invalid_otp`,
//! `reason_required`, `schema`, `unknown_node`.  Keep them exactly.

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    /// SSH transport-level connection failure (refused, timeout, exit 255, etc.).
    #[error("connection failed (node {node}): {message}")]
    Connection { node: String, message: String },
    /// Remote command exited with a non-zero status code.
    #[error("remote command failed on {node} (exit {code}): {stderr}")]
    RemoteExit {
        node: String,
        code: i32,
        stderr: String,
    },
    /// Remote process was killed by a signal (exit status absent).
    #[error("remote process signaled on {node}")]
    Signaled { node: String },
    /// Failed to spawn the remote command (local or mux-level error).
    #[error("failed to spawn remote command on {node}: {reason}")]
    Spawn { node: String, reason: String },
    /// Remote command timed out.
    #[error("remote command timed out on {node}")]
    Timeout { node: String },
    #[error("quote error: {0}")]
    Quote(String),
}

#[derive(Debug, thiserror::Error)]
pub enum HlError {
    #[error("not_found: {message}")]
    NotFound { message: String },
    #[error("ambiguous: {message}")]
    Ambiguous {
        message: String,
        candidates: Vec<serde_json::Value>,
    },
    #[error("unreachable: {node}: {message}")]
    Unreachable { node: String, message: String },
    #[error("write_locked")]
    WriteLocked,
    /// The centralized deploy mutex (`<docker_root>/.deployer/locks/<project>.lock`)
    /// is held by another operation. Distinct from `write_locked` (the OTP auth
    /// gate); this is the concurrency lock shared with homelab-deployer.
    #[error("locked: {message}")]
    Locked { message: String },
    #[error("invalid_otp")]
    InvalidOtp,
    #[error("reason_required")]
    ReasonRequired,
    #[error("schema: {field}: {message}")]
    Schema { field: String, message: String },
    #[error("invalid_input: {message}")]
    InvalidInput { message: String },
    #[error("unknown_node: {node}")]
    UnknownNode { node: String },
    /// An SSH failure that is *not* a "we never reached the node" failure.
    ///
    /// Connection- and timeout-class failures are classified as
    /// [`HlError::Unreachable`] by the `From<SshError>` impl below; this
    /// variant carries the rest (remote command exits, signals, spawn and
    /// quoting failures).
    #[error("ssh: {0}")]
    Ssh(#[source] SshError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("gitea: {0}")]
    Gitea(String),
    #[error("git: {0}")]
    Git(String),
    #[error("config: {0}")]
    Config(String),
    #[error("compose: {0}")]
    Compose(String),
}

/// Classify an [`SshError`] on its way into [`HlError`].
///
/// `Connection` and `Timeout` mean the command never ran — the node was not
/// reached — which is a distinct, machine-actionable condition from "the
/// command ran and failed". They become [`HlError::Unreachable`], the
/// `unreachable` code documented in TOOLS.md; everything else stays
/// [`HlError::Ssh`].
///
/// This is a hand-written impl rather than `#[from]` precisely so the
/// classification happens once, at the single conversion boundary, instead of
/// being re-derived at each call site.
///
/// Note that sites which construct `HlError::Ssh(..)` explicitly (rather than
/// via `?` / `.into()`) deliberately bypass this classification — see
/// `lock::acquire`, which reports the acquire error exactly as received.
impl From<SshError> for HlError {
    fn from(e: SshError) -> Self {
        match e {
            SshError::Connection { node, message } => HlError::Unreachable { node, message },
            SshError::Timeout { node } => HlError::Unreachable {
                node,
                message: "remote command timed out".to_string(),
            },
            other => HlError::Ssh(other),
        }
    }
}

pub type Result<T> = std::result::Result<T, HlError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_found_display_contains_code() {
        let e = HlError::NotFound {
            message: "no such service".into(),
        };
        assert!(e.to_string().contains("not_found"), "got: {e}");
    }

    #[test]
    fn ambiguous_display_contains_code() {
        let e = HlError::Ambiguous {
            message: "multiple matches".into(),
            candidates: vec![],
        };
        assert!(e.to_string().contains("ambiguous"), "got: {e}");
    }

    #[test]
    fn unreachable_display_contains_code() {
        let e = HlError::Unreachable {
            node: "charlie".into(),
            message: "timeout".into(),
        };
        assert!(e.to_string().contains("unreachable"), "got: {e}");
    }

    // ---- From<SshError> classification ------------------------------------

    #[test]
    fn connection_error_classifies_as_unreachable() {
        let e: HlError = SshError::Connection {
            node: "charlie".into(),
            message: "failed to connect to the remote host".into(),
        }
        .into();
        match &e {
            HlError::Unreachable { node, message } => {
                assert_eq!(node, "charlie");
                assert_eq!(message, "failed to connect to the remote host");
            }
            other => panic!("expected HlError::Unreachable; got: {other:?}"),
        }
        // The `unreachable` code is the TOOLS.md contract.
        assert!(e.to_string().contains("unreachable"), "got: {e}");
    }

    #[test]
    fn timeout_classifies_as_unreachable() {
        let e: HlError = SshError::Timeout {
            node: "alpha".into(),
        }
        .into();
        match &e {
            HlError::Unreachable { node, .. } => assert_eq!(node, "alpha"),
            other => panic!("expected HlError::Unreachable; got: {other:?}"),
        }
    }

    #[test]
    fn remote_exit_stays_ssh_and_keeps_stderr() {
        // The command ran — that is NOT an unreachable node, and the stderr
        // must survive the conversion.
        let e: HlError = SshError::RemoteExit {
            node: "charlie".into(),
            code: 1,
            stderr: "mkdir: Permission denied".into(),
        }
        .into();
        match &e {
            HlError::Ssh(SshError::RemoteExit { code, stderr, .. }) => {
                assert_eq!(*code, 1);
                assert!(stderr.contains("Permission denied"), "got: {stderr}");
            }
            other => panic!("expected HlError::Ssh(RemoteExit); got: {other:?}"),
        }
        assert!(
            !e.to_string().contains("unreachable"),
            "a failed remote command must not be reported as unreachable; got: {e}"
        );
    }

    #[test]
    fn spawn_and_signaled_stay_ssh() {
        // Spawn is a heterogeneous bucket (it also covers pipe I/O errors that
        // can occur after a connection was established), so it is deliberately
        // NOT classified as unreachable.
        let spawn: HlError = SshError::Spawn {
            node: "charlie".into(),
            reason: "child I/O error".into(),
        }
        .into();
        assert!(
            matches!(spawn, HlError::Ssh(SshError::Spawn { .. })),
            "got: {spawn:?}"
        );

        let signaled: HlError = SshError::Signaled {
            node: "charlie".into(),
        }
        .into();
        assert!(
            matches!(signaled, HlError::Ssh(SshError::Signaled { .. })),
            "got: {signaled:?}"
        );
    }

    #[test]
    fn write_locked_display_contains_code() {
        let e = HlError::WriteLocked;
        assert!(e.to_string().contains("write_locked"), "got: {e}");
    }

    #[test]
    fn invalid_otp_display_contains_code() {
        let e = HlError::InvalidOtp;
        assert!(e.to_string().contains("invalid_otp"), "got: {e}");
    }

    #[test]
    fn reason_required_display_contains_code() {
        let e = HlError::ReasonRequired;
        assert!(e.to_string().contains("reason_required"), "got: {e}");
    }

    #[test]
    fn schema_display_contains_code() {
        let e = HlError::Schema {
            field: "date".into(),
            message: "invalid format".into(),
        };
        assert!(e.to_string().contains("schema"), "got: {e}");
    }

    #[test]
    fn unknown_node_display_contains_code() {
        let e = HlError::UnknownNode {
            node: "bogus".into(),
        };
        assert!(e.to_string().contains("unknown_node"), "got: {e}");
    }

    #[test]
    fn ssh_connection_display() {
        let e = SshError::Connection {
            node: "charlie".into(),
            message: "refused".into(),
        };
        assert!(e.to_string().contains("connection failed"), "got: {e}");
    }

    #[test]
    fn ssh_remote_exit_display() {
        let e = SshError::RemoteExit {
            node: "charlie".into(),
            code: 1,
            stderr: "err".into(),
        };
        assert!(e.to_string().contains("remote command failed"), "got: {e}");
        assert!(e.to_string().contains("exit 1"), "got: {e}");
    }

    #[test]
    fn ssh_signaled_display() {
        let e = SshError::Signaled {
            node: "charlie".into(),
        };
        assert!(e.to_string().contains("signaled"), "got: {e}");
    }

    #[test]
    fn ssh_spawn_display() {
        let e = SshError::Spawn {
            node: "charlie".into(),
            reason: "mux error".into(),
        };
        assert!(e.to_string().contains("spawn"), "got: {e}");
    }

    #[test]
    fn ssh_timeout_display() {
        let e = SshError::Timeout {
            node: "charlie".into(),
        };
        assert!(e.to_string().contains("timed out"), "got: {e}");
    }

    #[test]
    fn hlerror_ssh_from() {
        let ssh = SshError::Quote("bad char".into());
        let hl: HlError = ssh.into();
        assert!(hl.to_string().contains("ssh:"), "got: {hl}");
    }
}
