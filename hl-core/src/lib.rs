pub mod changelog;
pub mod config;
pub mod error;
pub mod exec;
pub mod inventory;
pub mod model;
pub mod ops;

// Re-exports for convenience
pub use config::Config;
pub use error::{CoreError, Result};
pub use model::{Node, NodesResponse};

/// Load nodes from inventory and optionally filter them.
///
/// This is the backing function for both `hl nodes` and the MCP `homelab_nodes` tool.
/// No SSH connection is required — this is a pure inventory read.
///
/// # Arguments
/// - `cfg`: runtime config (provides `inventory_path`)
/// - `node`: if `Some`, return only the node with this exact name
/// - `enabled_only`: if `true`, exclude `enabled: false` nodes
pub async fn nodes(cfg: &Config, node: Option<&str>, enabled_only: bool) -> Result<NodesResponse> {
    let mut all = inventory::load(&cfg.inventory_path)?;

    if enabled_only {
        all = inventory::enabled_only(all);
    }

    if let Some(name) = node {
        let found = inventory::find_one(&all, name)?;
        return Ok(NodesResponse { nodes: vec![found] });
    }

    Ok(NodesResponse { nodes: all })
}
