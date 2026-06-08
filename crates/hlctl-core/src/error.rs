//! Error types for homelab-ctl.
//!
//! The variant names in `#[error("...")]` strings are the TOOLS.md contract:
//! `not_found`, `ambiguous`, `unreachable`, `write_locked`, `invalid_otp`,
//! `reason_required`, `schema`, `unknown_node`.  Keep them exactly.

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("connection failed (node {node}, exit 255): {message}")]
    Connection { node: String, message: String },
    #[error("command failed (exit {returncode}): {message}")]
    Command {
        message: String,
        returncode: i32,
        stderr: String,
    },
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
    #[error("unknown_node: {node}")]
    UnknownNode { node: String },
    #[error("ssh: {0}")]
    Ssh(#[from] SshError),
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
    fn ssh_command_display() {
        let e = SshError::Command {
            message: "oops".into(),
            returncode: 1,
            stderr: "err".into(),
        };
        assert!(e.to_string().contains("command failed"), "got: {e}");
    }

    #[test]
    fn hlerror_ssh_from() {
        let ssh = SshError::Quote("bad char".into());
        let hl: HlError = ssh.into();
        assert!(hl.to_string().contains("ssh:"), "got: {hl}");
    }
}
