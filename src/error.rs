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
}

#[derive(Debug, thiserror::Error)]
pub enum SshError {
    #[error("SSH connection failed: {message}")]
    Connection {
        message: String,
        returncode: i32,
        stderr: String,
    },

    #[error("SSH command failed: {message}")]
    Command {
        message: String,
        returncode: i32,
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
