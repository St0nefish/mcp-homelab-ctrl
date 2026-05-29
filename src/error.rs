use std::io;

#[derive(Debug, thiserror::Error)]
pub enum DeployerError {
    #[error("SSH: {0}")]
    Ssh(#[from] SshError),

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

    #[error("Deployment: {0}")]
    Deployment(String),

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
}

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("SSH connection failed: {message}")]
    Connection {
        message: String,
        returncode: i32,
        stdout: String,
        stderr: String,
    },

    #[error("SSH command failed: {message}")]
    Command {
        message: String,
        returncode: i32,
        stdout: String,
        stderr: String,
    },

    #[error("SSH error: {0}")]
    General(String),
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

pub type Result<T> = std::result::Result<T, DeployerError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deployer_error_docker_display() {
        let e = DeployerError::Docker("msg".into());
        assert!(e.to_string().contains("Docker"));
    }

    #[test]
    fn test_deployer_error_zfs_display() {
        let e = DeployerError::Zfs("msg".into());
        assert!(e.to_string().contains("ZFS"));
    }

    #[test]
    fn test_deployer_error_btrfs_display() {
        let e = DeployerError::Btrfs("msg".into());
        assert!(e.to_string().contains("Btrfs"));
    }

    #[test]
    fn test_deployer_error_validation_display() {
        let e = DeployerError::Validation("msg".into());
        assert!(e.to_string().contains("Validation"));
    }

    #[test]
    fn test_deployer_error_git_display() {
        let e = DeployerError::Git("msg".into());
        assert!(e.to_string().contains("Git"));
    }

    #[test]
    fn test_deployer_error_gitea_display() {
        let e = DeployerError::Gitea("msg".into());
        assert!(e.to_string().contains("Gitea"));
    }

    #[test]
    fn test_deployer_error_not_supported_display() {
        let e = DeployerError::NotSupported("rollback".into());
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
    fn test_ssh_error_connection_display() {
        let e = SshError::Connection {
            message: "conn".into(),
            returncode: 255,
            stdout: String::new(),
            stderr: String::new(),
        };
        assert!(e.to_string().to_lowercase().contains("connection"));
    }

    #[test]
    fn test_ssh_error_command_display() {
        let e = SshError::Command {
            message: "cmd".into(),
            returncode: 1,
            stdout: String::new(),
            stderr: String::new(),
        };
        assert!(e.to_string().to_lowercase().contains("command"));
    }
}
