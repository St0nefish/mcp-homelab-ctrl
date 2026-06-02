use std::path::PathBuf;

/// Runtime configuration for homelab-ctl.
///
/// # Defaults
/// - `inventory_path`: `$HOME/Workspace/homelab-admin/inventory/nodes.yaml`
/// - `changelog_repo`: `$HOME/Workspace/homelab-admin`
/// - `ssh_user`: `None` — the per-node `ssh_user` from inventory is used.
///   In the deployed alpha container this is overridden to `"deploy"` via
///   `HL_SSH_USER=deploy` in the container environment.
#[derive(Debug, Clone)]
pub struct Config {
    /// Path to the `nodes.yaml` inventory file.
    pub inventory_path: PathBuf,

    /// Root of the `homelab-admin` git repo (for changelog operations).
    pub changelog_repo: PathBuf,

    /// SSH user override. When `Some`, overrides the per-node `ssh_user` field
    /// for all SSH connections. When `None`, the per-node field is used.
    pub ssh_user: Option<String>,
}

impl Config {
    /// Build a `Config` from environment variables, falling back to defaults.
    ///
    /// | Variable            | Field              |
    /// |---------------------|--------------------|
    /// | `HL_INVENTORY`      | `inventory_path`   |
    /// | `HL_CHANGELOG_REPO` | `changelog_repo`   |
    /// | `HL_SSH_USER`       | `ssh_user`         |
    pub fn from_env() -> Self {
        let home = home_dir();

        let inventory_path = std::env::var("HL_INVENTORY")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join("Workspace/homelab-admin/inventory/nodes.yaml"));

        let changelog_repo = std::env::var("HL_CHANGELOG_REPO")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join("Workspace/homelab-admin"));

        let ssh_user = std::env::var("HL_SSH_USER").ok();

        Self {
            inventory_path,
            changelog_repo,
            ssh_user,
        }
    }
}

fn home_dir() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/root"))
}
