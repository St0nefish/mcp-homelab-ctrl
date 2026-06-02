use thiserror::Error;

/// Core error type for homelab-ctl operations.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("YAML parse error: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// SSH connection failure to a specific host.
    #[error("SSH connection failed to {host}: {source}")]
    SshConnect {
        host: String,
        #[source]
        source: openssh::Error,
    },

    /// Generic SSH operational error.
    #[error("SSH error: {0}")]
    Ssh(#[from] openssh::Error),

    /// The requested resource was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// The query matched multiple candidates and cannot be resolved without disambiguation.
    #[error("ambiguous match — candidates: {}", candidates.join(", "))]
    Ambiguous { candidates: Vec<String> },

    /// A node is reachable in inventory but not responding over SSH.
    #[error("node unreachable: {node}")]
    Unreachable { node: String },

    /// Schema validation failure (e.g. changelog entry validation).
    #[error("schema error: {0}")]
    Schema(String),

    /// The named node does not exist in inventory.
    #[error("unknown node: {0}")]
    UnknownNode(String),

    /// Capability stub — this operation is not yet implemented.
    #[error("not implemented: {0}")]
    NotImplemented(&'static str),
}

/// Convenience Result alias.
pub type Result<T> = std::result::Result<T, CoreError>;
