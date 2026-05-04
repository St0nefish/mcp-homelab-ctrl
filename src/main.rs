use homelab_deployer::cli;
use homelab_deployer::error::DeployerError;
use homelab_deployer::output;

/// Map a `DeployerError` to a process exit code.
///
/// Exit codes:
/// - `0` – success (never returned here)
/// - `1` – configuration / validation error (developer issue, not retryable)
/// - `2` – runtime / infrastructure error (SSH, Docker, IO, …; may be transient)
pub fn exit_code_for(err: &DeployerError) -> i32 {
    match err {
        DeployerError::Config(_) | DeployerError::Validation(_) => 1,
        _ => 2,
    }
}

fn main() {
    // Register a signal handler for Ctrl-C (SIGINT) and SIGTERM so that
    // std::process::exit() is called on interrupt.  This causes Rust to run all
    // Drop impls — including SshClient::drop (closes ControlMaster) and
    // DeployLockGuard::drop (removes the remote lock directory) — preventing
    // orphaned SSH sockets and stale locks that would block the next deploy for
    // up to 60 seconds.  See issue #233.
    ctrlc::set_handler(|| {
        eprintln!("\nReceived interrupt; cleaning up...");
        std::process::exit(130); // 128 + SIGINT(2)
    })
    .expect("failed to set Ctrl-C handler");

    if let Err(e) = cli::run() {
        output::log_error(&e.to_string());
        std::process::exit(exit_code_for(&e));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homelab_deployer::error::{ConfigError, DeployerError, SshError};

    #[test]
    fn test_config_error_exits_1() {
        let e = DeployerError::Config(ConfigError::NotFound("missing.json".into()));
        assert_eq!(exit_code_for(&e), 1);
    }

    #[test]
    fn test_config_parse_error_exits_1() {
        let e = DeployerError::Config(ConfigError::Parse("bad json".into()));
        assert_eq!(exit_code_for(&e), 1);
    }

    #[test]
    fn test_validation_error_exits_1() {
        let e = DeployerError::Validation("invalid compose".into());
        assert_eq!(exit_code_for(&e), 1);
    }

    #[test]
    fn test_ssh_error_exits_2() {
        let e = DeployerError::Ssh(SshError::General("connection refused".into()));
        assert_eq!(exit_code_for(&e), 2);
    }

    #[test]
    fn test_docker_error_exits_2() {
        let e = DeployerError::Docker("container failed".into());
        assert_eq!(exit_code_for(&e), 2);
    }

    #[test]
    fn test_io_error_exits_2() {
        let e = DeployerError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "permission denied",
        ));
        assert_eq!(exit_code_for(&e), 2);
    }

    #[test]
    fn test_deployment_error_exits_2() {
        let e = DeployerError::Deployment("rollback failed".into());
        assert_eq!(exit_code_for(&e), 2);
    }

    #[test]
    fn test_git_error_exits_2() {
        let e = DeployerError::Git("push failed".into());
        assert_eq!(exit_code_for(&e), 2);
    }

    #[test]
    fn test_zfs_error_exits_2() {
        let e = DeployerError::Zfs("snapshot failed".into());
        assert_eq!(exit_code_for(&e), 2);
    }
}
