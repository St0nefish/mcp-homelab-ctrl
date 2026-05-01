use std::path::PathBuf;
use std::process::Command;

use clap::{Parser, Subcommand};

use crate::deployment::Deployer;
use crate::error::DeployerError;
use crate::node_deployment::NodeDeployer;
use crate::output;
use crate::run_config::RunConfig;
use crate::validation;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Parser)]
#[command(name = "homelab-deploy", version = VERSION, about = "Homelab deployment tools")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Deployment commands
    Deploy {
        #[command(subcommand)]
        command: DeployCommands,
    },
    /// Validate docker-compose file
    Validate {
        /// Node name
        node: String,
        /// Project name
        project: String,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
    },
    /// Unlock git-crypt encrypted secrets
    #[command(name = "unlock-secrets")]
    UnlockSecrets {
        /// Base64-encoded git-crypt key (or set GIT_CRYPT_KEY env var)
        #[arg(long, env = "GIT_CRYPT_KEY")]
        key: String,
    },
    /// Configure SSH for CI/CD deployment
    #[command(name = "setup-ssh")]
    SetupSsh {
        /// Node names
        #[arg(required = true)]
        nodes: Vec<String>,
        /// SSH private key (or set SSH_KEY env var)
        #[arg(long, env = "SSH_KEY")]
        key: Option<String>,
        /// SSH directory (defaults to ~/.ssh)
        #[arg(long, hide = true)]
        ssh_dir: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum DeployCommands {
    /// Deploy a single project
    Project {
        /// Node name
        node: String,
        /// Project name
        project: String,
        /// Pull latest images before deploying
        #[arg(long)]
        pull: bool,
        /// Don't pull latest images
        #[arg(long, conflicts_with = "pull")]
        no_pull: bool,
        /// Show what would be deployed without making changes
        #[arg(long)]
        dry_run: bool,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
        /// Path to SSH private key file
        #[arg(long = "ssh-key", value_name = "FILE")]
        ssh_key: Option<PathBuf>,
        /// Disable SSH strict host key checking
        #[arg(long = "no-strict-host-check")]
        no_strict_host_check: bool,
        /// Override SSH host from node config
        #[arg(long)]
        host: Option<String>,
        /// Override SSH port from node config
        #[arg(long)]
        port: Option<u16>,
    },
    /// Deploy all enabled projects on a node
    Node {
        /// Node name
        node: String,
        /// Pull latest images before deploying
        #[arg(long)]
        pull: bool,
        /// Don't pull latest images
        #[arg(long, conflicts_with = "pull")]
        no_pull: bool,
        /// Show what would be deployed without making changes
        #[arg(long)]
        dry_run: bool,
        /// Enable CI mode: auto-detect git SHAs for state tracking
        #[arg(long)]
        ci: bool,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
        /// Path to SSH private key file
        #[arg(long = "ssh-key", value_name = "FILE")]
        ssh_key: Option<PathBuf>,
        /// Disable SSH strict host key checking
        #[arg(long = "no-strict-host-check")]
        no_strict_host_check: bool,
        /// Override SSH host from node config
        #[arg(long)]
        host: Option<String>,
        /// Override SSH port from node config
        #[arg(long)]
        port: Option<u16>,
    },
}

fn resolve_pull(pull: bool, no_pull: bool) -> Option<bool> {
    if pull {
        Some(true)
    } else if no_pull {
        Some(false)
    } else {
        None
    }
}

pub fn run() -> Result<(), DeployerError> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Deploy { command } => match command {
            DeployCommands::Project {
                node,
                project,
                pull,
                no_pull,
                dry_run,
                base_dir,
                ssh_key,
                no_strict_host_check,
                host,
                port,
            } => {
                let config = RunConfig {
                    node: Some(node),
                    project: Some(project),
                    base_dir,
                    dry_run,
                    pull_override: resolve_pull(pull, no_pull),
                    ssh_identity_file: ssh_key,
                    ssh_strict_host_checking: !no_strict_host_check,
                    ssh_host: host,
                    ssh_port: port,
                    ..Default::default()
                };
                let deployer = Deployer::new(config)?;
                deployer.deploy(false)?;
                Ok(())
            }
            DeployCommands::Node {
                node,
                pull,
                no_pull,
                dry_run,
                ci,
                base_dir,
                ssh_key,
                no_strict_host_check,
                host,
                port,
            } => {
                let config = if ci {
                    let mut ci_config = RunConfig::for_ci(&node, base_dir.clone(), dry_run)?;
                    ci_config.pull_override = resolve_pull(pull, no_pull);
                    ci_config.ssh_identity_file = ssh_key;
                    ci_config.ssh_strict_host_checking = !no_strict_host_check;
                    ci_config.ssh_host = host;
                    ci_config.ssh_port = port;
                    ci_config
                } else {
                    RunConfig {
                        node: Some(node),
                        base_dir,
                        dry_run,
                        pull_override: resolve_pull(pull, no_pull),
                        ssh_identity_file: ssh_key,
                        ssh_strict_host_checking: !no_strict_host_check,
                        ssh_host: host,
                        ssh_port: port,
                        ..Default::default()
                    }
                };
                let deployer = NodeDeployer::new(config)?;
                deployer.deploy_all()?;
                Ok(())
            }
        },
        Commands::Validate {
            node,
            project,
            base_dir,
        } => {
            let root = base_dir
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            let compose_file = root.join(format!("nodes/{node}/{project}/docker-compose.yml"));
            validation::validate_compose(&compose_file)?;
            Ok(())
        }
        Commands::UnlockSecrets { key } => {
            output::log_step("Unlocking git-crypt secrets...");

            let key_bytes =
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &key).map_err(
                    |e| DeployerError::Deployment(format!("Failed to decode base64 key: {e}")),
                )?;

            let key_file = tempfile::NamedTempFile::new().map_err(DeployerError::Io)?;
            std::fs::write(key_file.path(), &key_bytes)?;

            let result = Command::new("git-crypt")
                .args(["unlock", &key_file.path().to_string_lossy()])
                .output()
                .map_err(|e| DeployerError::Deployment(format!("Failed to run git-crypt: {e}")))?;

            if !result.status.success() {
                let stderr = String::from_utf8_lossy(&result.stderr);
                output::log_error(&format!("git-crypt unlock failed: {stderr}"));
                return Err(DeployerError::Deployment(format!(
                    "git-crypt unlock failed: {stderr}"
                )));
            }

            output::log_success("Secrets unlocked");

            // Show status
            if let Ok(status_result) = Command::new("git-crypt").arg("status").output() {
                let stdout = String::from_utf8_lossy(&status_result.stdout);
                let decrypted: Vec<&str> = stdout
                    .lines()
                    .filter(|l| {
                        l.contains("secrets/") && !l.to_lowercase().contains("not encrypted")
                    })
                    .collect();
                if !decrypted.is_empty() {
                    output::log_info(&format!("Decrypted {} secret file(s)", decrypted.len()));
                }
            }

            Ok(())
        }
        Commands::SetupSsh {
            nodes,
            key,
            ssh_dir,
        } => {
            output::log_step("Configuring SSH...");

            let ssh_dir = ssh_dir.unwrap_or_else(|| dirs_or_home().join(".ssh"));
            std::fs::create_dir_all(&ssh_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o700))?;
            }

            if let Some(ref key_content) = key {
                let key_path = ssh_dir.join("id_rsa");
                let mut content = key_content.clone();
                if !content.ends_with('\n') {
                    content.push('\n');
                }
                std::fs::write(&key_path, &content)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))?;
                }
                output::log_info(&format!("SSH key written to {}", key_path.display()));
            } else {
                output::log_info("Using SSH agent for authentication");
            }

            for node in &nodes {
                let node_config_path = PathBuf::from(format!("nodes/{node}/deploy.json"));
                if !node_config_path.exists() {
                    output::log_error(&format!(
                        "Node deploy.json not found: {}",
                        node_config_path.display()
                    ));
                    return Err(DeployerError::Deployment(format!(
                        "Node deploy.json not found: {}",
                        node_config_path.display()
                    )));
                }

                let node_config = crate::config::NodeConfig::from_file(&node_config_path)?;
                let host = &node_config.host;

                output::log_info(&format!("Adding host key for {node} ({host})..."));

                let result = Command::new("ssh-keyscan")
                    .args(["-H", host])
                    .output()
                    .map_err(|e| DeployerError::Deployment(format!("ssh-keyscan failed: {e}")))?;

                if !result.status.success() {
                    let stderr = String::from_utf8_lossy(&result.stderr);
                    output::log_error(&format!("ssh-keyscan failed for {host}: {stderr}"));
                    return Err(DeployerError::Deployment(format!(
                        "ssh-keyscan failed for {host}"
                    )));
                }

                let known_hosts = ssh_dir.join("known_hosts");
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&known_hosts)?;
                f.write_all(&result.stdout)?;

                output::log_success(&format!("SSH configured for: {node} ({host})"));
            }

            output::log_success(&format!("SSH setup complete for {} node(s)", nodes.len()));
            Ok(())
        }
    }
}

fn dirs_or_home() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/root"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_pull_true_false_returns_some_true() {
        assert_eq!(resolve_pull(true, false), Some(true));
    }

    #[test]
    fn test_resolve_pull_false_true_returns_some_false() {
        assert_eq!(resolve_pull(false, true), Some(false));
    }

    #[test]
    fn test_resolve_pull_false_false_returns_none() {
        assert_eq!(resolve_pull(false, false), None);
    }
}
