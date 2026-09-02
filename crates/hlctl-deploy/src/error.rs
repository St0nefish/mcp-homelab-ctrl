use std::io;

#[derive(Debug, thiserror::Error)]
pub enum DeployError {
    /// Structured SSH error — preserves the full `SshError` variant chain.
    #[error("SSH: {0}")]
    Ssh(#[from] hlctl_core::error::SshError),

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

    /// Structured hlctl-core error — preserves the full `HlError` variant chain.
    #[error("Core: {0}")]
    Core(#[from] hlctl_core::error::HlError),

    /// Deploy-mutex acquisition failed.  Carries the underlying `HlError` so the
    /// real cause (lock held, SSH transport failure, remote command exit) stays
    /// inspectable, while naming the phase that failed.  Deliberately not
    /// `#[from]`: only the lock-acquire call site should produce it.
    #[error("Deploy lock: {0}")]
    Lock(#[source] hlctl_core::error::HlError),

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
        let hl = hlctl_core::error::HlError::WriteLocked;
        let de: DeployError = hl.into();
        assert!(
            matches!(de, DeployError::Core(_)),
            "HlError should convert to DeployError::Core (structural chain preserved)"
        );
    }

    #[test]
    fn test_from_ssherror() {
        let ssh = hlctl_core::error::SshError::Quote("bad char".into());
        let de: DeployError = ssh.into();
        assert!(
            matches!(de, DeployError::Ssh(_)),
            "SshError should convert to DeployError::Ssh"
        );
    }
}
