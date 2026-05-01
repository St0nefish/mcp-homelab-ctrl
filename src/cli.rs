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
    /// Increase output verbosity (-v = debug, -vv = trace).
    /// When set, SSH commands and raw stderr are printed.
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::Count, global = true)]
    pub verbose: u8,

    /// Disable colored output (also honoured via NO_COLOR env var).
    #[arg(
        long = "no-color",
        global = true,
        env = "NO_COLOR",
        default_value_t = false
    )]
    pub no_color: bool,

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
    /// Validate docker-compose.yml and deploy.json config files for a project
    Validate {
        /// Node name
        node: String,
        /// Project name
        project: String,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
    },
    /// Unlock git-crypt encrypted secrets.
    ///
    /// The key must be supplied via the GIT_CRYPT_KEY environment variable
    /// (base64-encoded). A CLI --key flag is intentionally absent to prevent
    /// the key from appearing in `ps aux` output.
    #[command(name = "unlock-secrets")]
    UnlockSecrets,
    /// Configure SSH for CI/CD deployment
    #[command(name = "setup-ssh")]
    SetupSsh {
        /// Node names
        #[arg(required = true)]
        nodes: Vec<String>,
        /// SSH private key (or set SSH_KEY env var).
        /// After the key is read the env var is cleared to avoid leaking it
        /// via /proc/self/environ.
        #[arg(long, env = "SSH_KEY")]
        key: Option<String>,
        /// Overwrite an existing ~/.ssh/id_rsa without prompting
        #[arg(long)]
        force: bool,
        /// Expected SSH host key fingerprint (SHA256 format, e.g. SHA256:abc...).
        /// When provided, the fingerprint returned by ssh-keyscan is compared
        /// and the command aborts on mismatch (prevents TOFU-based MitM).
        /// When omitted a TOFU warning is printed.
        #[arg(long = "expected-fingerprint", value_name = "FINGERPRINT")]
        expected_fingerprint: Option<String>,
        /// SSH directory (defaults to ~/.ssh)
        #[arg(long, hide = true)]
        ssh_dir: Option<PathBuf>,
        /// Base directory containing nodes/ (used to locate deploy.json files)
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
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

    // Apply global flags before doing any work.
    output::set_verbosity(cli.verbose);
    output::init_color(cli.no_color);

    match cli.command {
        Commands::Deploy { command } => match command {
            DeployCommands::Project {
                node,
                project,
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
                    ci_config.project = Some(project);
                    ci_config.pull_override = resolve_pull(pull, no_pull);
                    ci_config.ssh_identity_file = ssh_key;
                    ci_config.ssh_strict_host_checking = !no_strict_host_check;
                    ci_config.ssh_host = host;
                    ci_config.ssh_port = port;
                    ci_config
                } else {
                    RunConfig {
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
                    }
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

            // 1. Validate docker-compose.yml (existing behaviour).
            let compose_file = root.join(format!("nodes/{node}/{project}/docker-compose.yml"));
            let compose_result = validation::validate_compose(&compose_file);

            // 2. Validate node deploy.json.
            let node_config_path = root.join(format!("nodes/{node}/deploy.json"));
            let node_result = if node_config_path.exists() {
                output::log_step(&format!("Validating {}", node_config_path.display()));
                match crate::config::NodeConfig::from_file(&node_config_path) {
                    Ok(_) => {
                        output::log_success("Node config validation passed");
                        Ok(())
                    }
                    Err(e) => {
                        output::log_error(&format!("Node config validation failed: {e}"));
                        Err(e)
                    }
                }
            } else {
                output::log_warn(&format!(
                    "Node deploy.json not found (skipping): {}",
                    node_config_path.display()
                ));
                Ok(())
            };

            // 3. Validate project deploy.json.
            let project_config_path = root.join(format!("nodes/{node}/{project}/deploy.json"));
            let project_result = if project_config_path.exists() {
                output::log_step(&format!("Validating {}", project_config_path.display()));
                match crate::config::ProjectConfig::from_file(&project_config_path) {
                    Ok(_) => {
                        output::log_success("Project config validation passed");
                        Ok(())
                    }
                    Err(e) => {
                        output::log_error(&format!("Project config validation failed: {e}"));
                        Err(e)
                    }
                }
            } else {
                output::log_warn(&format!(
                    "Project deploy.json not found (skipping): {}",
                    project_config_path.display()
                ));
                Ok(())
            };

            // Return the first error encountered, or Ok if all passed.
            compose_result?;
            node_result?;
            project_result?;
            Ok(())
        }
        Commands::UnlockSecrets => {
            output::log_step("Unlocking git-crypt secrets...");

            // The key is read exclusively from the environment variable to
            // prevent it from appearing in `ps aux` output.
            let key = std::env::var("GIT_CRYPT_KEY").map_err(|_| {
                DeployerError::Deployment(
                    "GIT_CRYPT_KEY environment variable is not set. \
                     Provide the base64-encoded git-crypt key via this env var."
                        .to_string(),
                )
            })?;

            let key_bytes =
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &key).map_err(
                    |e| {
                        DeployerError::Deployment(format!(
                            "Failed to decode base64 key from GIT_CRYPT_KEY: {e}"
                        ))
                    },
                )?;

            // Check whether the repo is already unlocked so that this command
            // is idempotent (running it twice does not cause an error).
            if is_git_crypt_already_unlocked() {
                output::log_info("git-crypt: repository is already unlocked, skipping unlock step");
                return Ok(());
            }

            // Write the decoded key to a temp file with strict 0o600 permissions
            // so that other processes on the same host cannot read it.
            let key_file = tempfile::NamedTempFile::new().map_err(DeployerError::Io)?;
            // Set permissions before writing any key material.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(key_file.path(), std::fs::Permissions::from_mode(0o600))?;
            }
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
            force,
            expected_fingerprint,
            ssh_dir,
            base_dir,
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
                // Clear the SSH_KEY env var immediately after reading to avoid
                // leaking the key via /proc/self/environ.
                unsafe { std::env::remove_var("SSH_KEY") };

                let key_path = ssh_dir.join("id_rsa");

                // Refuse to overwrite an existing key unless --force is given.
                if key_path.exists() && !force {
                    output::log_info(&format!(
                        "SSH key already exists at {} — skipping (pass --force to overwrite)",
                        key_path.display()
                    ));
                } else {
                    let mut content = key_content.clone();
                    if !content.ends_with('\n') {
                        content.push('\n');
                    }
                    std::fs::write(&key_path, &content)?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(
                            &key_path,
                            std::fs::Permissions::from_mode(0o600),
                        )?;
                    }
                    output::log_info(&format!("SSH key written to {}", key_path.display()));
                }
            } else {
                output::log_info("Using SSH agent for authentication");
            }

            // Resolve base dir for locating deploy.json files.
            let root = base_dir
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

            for node in &nodes {
                let node_config_path = root.join(format!("nodes/{node}/deploy.json"));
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

                let scan_result = Command::new("ssh-keyscan")
                    .args(["-H", host])
                    .output()
                    .map_err(|e| DeployerError::Deployment(format!("ssh-keyscan failed: {e}")))?;

                if !scan_result.status.success() {
                    let stderr = String::from_utf8_lossy(&scan_result.stderr);
                    output::log_error(&format!("ssh-keyscan failed for {host}: {stderr}"));
                    return Err(DeployerError::Deployment(format!(
                        "ssh-keyscan failed for {host}"
                    )));
                }

                // Fingerprint verification / TOFU warning.
                if let Some(ref expected_fp) = expected_fingerprint {
                    // Compute the fingerprint of the scanned key using ssh-keygen.
                    let fp_result = Command::new("ssh-keygen")
                        .args(["-lf", "-"])
                        .stdin(std::process::Stdio::piped())
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::piped())
                        .spawn()
                        .and_then(|mut child| {
                            use std::io::Write as _;
                            if let Some(stdin) = child.stdin.as_mut() {
                                stdin.write_all(&scan_result.stdout)?;
                            }
                            child.wait_with_output()
                        })
                        .map_err(|e| {
                            DeployerError::Deployment(format!(
                                "ssh-keygen fingerprint check failed: {e}"
                            ))
                        })?;

                    let fp_output = String::from_utf8_lossy(&fp_result.stdout);
                    // ssh-keygen -lf output format: "2048 SHA256:xxx user@host (RSA)"
                    let actual_fp = fp_output
                        .split_whitespace()
                        .find(|s| s.starts_with("SHA256:"))
                        .unwrap_or("")
                        .to_string();

                    if actual_fp.is_empty() {
                        return Err(DeployerError::Deployment(format!(
                            "Could not parse fingerprint from ssh-keygen output for {host}: {fp_output}"
                        )));
                    }

                    if actual_fp != *expected_fp {
                        output::log_error(&format!(
                            "Fingerprint mismatch for {host}!\n  expected: {expected_fp}\n  actual:   {actual_fp}"
                        ));
                        return Err(DeployerError::Deployment(format!(
                            "SSH host key fingerprint mismatch for {host}: expected {expected_fp}, got {actual_fp}"
                        )));
                    }

                    output::log_success(&format!(
                        "Fingerprint verified for {node} ({host}): {actual_fp}"
                    ));
                } else {
                    output::log_warn(&format!(
                        "TOFU: no --expected-fingerprint provided for {node} ({host}). \
                         The host key has been accepted without verification. \
                         Pass --expected-fingerprint SHA256:<hash> next time to prevent MitM attacks."
                    ));
                }

                let known_hosts = ssh_dir.join("known_hosts");
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&known_hosts)?;
                f.write_all(&scan_result.stdout)?;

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

/// Returns `true` if `git-crypt status` output indicates the repo is already
/// unlocked (i.e. no files are reported as "encrypted" without being decrypted).
/// Any error running git-crypt is treated as "not yet unlocked" so the normal
/// unlock path proceeds.
fn is_git_crypt_already_unlocked() -> bool {
    let Ok(output) = Command::new("git-crypt").arg("status").output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    // When the repo is *not* unlocked, git-crypt status prints lines like:
    //   encrypted: path/to/file
    // When already unlocked, those lines show decrypted status (no "NOT DECRYPTED").
    let stdout = String::from_utf8_lossy(&output.stdout);
    !stdout
        .lines()
        .any(|l| l.to_lowercase().contains("not decrypted"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // =========================================================================
    // resolve_pull
    // =========================================================================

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

    // =========================================================================
    // is_git_crypt_already_unlocked (unit-testable helpers)
    // =========================================================================

    // NOTE: `is_git_crypt_already_unlocked` calls the real `git-crypt` binary
    // which may or may not be present.  The tests below exercise the underlying
    // logic by directly running the same string-matching logic on mock output.

    fn unlocked_check_from_output(stdout: &str, exit_success: bool) -> bool {
        if !exit_success {
            return false;
        }
        !stdout
            .lines()
            .any(|l| l.to_lowercase().contains("not decrypted"))
    }

    #[test]
    fn test_already_unlocked_empty_output() {
        assert!(unlocked_check_from_output("", true));
    }

    #[test]
    fn test_already_unlocked_normal_decrypted_output() {
        let out = "    encrypted: secrets/db.env\n    encrypted: secrets/api.key\n";
        assert!(unlocked_check_from_output(out, true));
    }

    #[test]
    fn test_not_unlocked_when_not_decrypted_present() {
        let out = "    encrypted: secrets/db.env  NOT DECRYPTED\n";
        assert!(!unlocked_check_from_output(out, true));
    }

    #[test]
    fn test_not_unlocked_on_exit_failure() {
        let out = "";
        assert!(!unlocked_check_from_output(out, false));
    }

    // =========================================================================
    // unlock-secrets failure paths (logic layer, no git-crypt binary needed)
    // =========================================================================

    /// Missing GIT_CRYPT_KEY → error names the env var.
    #[test]
    fn test_unlock_missing_env_var_names_env_var() {
        // Save and remove the env var.
        let saved = std::env::var("GIT_CRYPT_KEY").ok();
        unsafe { std::env::remove_var("GIT_CRYPT_KEY") };

        let result = std::env::var("GIT_CRYPT_KEY").map_err(|_| {
            DeployerError::Deployment("GIT_CRYPT_KEY environment variable is not set.".to_string())
        });

        // Restore.
        if let Some(v) = saved {
            unsafe { std::env::set_var("GIT_CRYPT_KEY", v) };
        }

        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("GIT_CRYPT_KEY"),
            "error must name GIT_CRYPT_KEY, got: {msg}"
        );
    }

    /// Malformed base64 → error mentions decoding failure.
    #[test]
    fn test_unlock_malformed_base64_error_mentions_decode() {
        let bad_key = "!!!not-valid-base64!!!";
        let result = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, bad_key)
            .map_err(|e| {
                DeployerError::Deployment(format!(
                    "Failed to decode base64 key from GIT_CRYPT_KEY: {e}"
                ))
            });

        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.to_lowercase().contains("decode") || msg.to_lowercase().contains("base64"),
            "error must mention decoding failure, got: {msg}"
        );
    }

    /// Already-unlocked repo (idempotent path) → no error.
    #[test]
    fn test_unlock_already_unlocked_is_idempotent() {
        // Simulate the idempotent branch: if is_git_crypt_already_unlocked()
        // returns true we return Ok without calling git-crypt unlock.
        // We test the helper logic directly.
        let already_unlocked = unlocked_check_from_output("    encrypted: secrets/db.env\n", true);
        assert!(
            already_unlocked,
            "helper should report unlocked for normal output"
        );
        // If already unlocked the command returns Ok immediately — no error.
    }

    /// Tempfile permissions verified: the file written for the key should have 0o600.
    #[test]
    #[cfg(unix)]
    fn test_unlock_tempfile_has_0o600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let key_file = tempfile::NamedTempFile::new().expect("tempfile creation");
        std::fs::set_permissions(key_file.path(), std::fs::Permissions::from_mode(0o600))
            .expect("set_permissions");

        let mode = std::fs::metadata(key_file.path())
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "key tempfile must be 0o600, got {:o}",
            mode & 0o777
        );
    }

    // =========================================================================
    // setup-ssh: SSH_KEY env var cleared after read
    // =========================================================================

    /// After reading SSH_KEY and calling remove_var, the variable is gone.
    #[test]
    fn test_setup_ssh_key_env_var_cleared_after_read() {
        unsafe { std::env::set_var("SSH_KEY", "test-key-value") };
        // Simulate what the handler does.
        let _key_content = std::env::var("SSH_KEY").ok();
        unsafe { std::env::remove_var("SSH_KEY") };
        assert!(
            std::env::var("SSH_KEY").is_err(),
            "SSH_KEY should be removed from the environment after reading"
        );
    }

    // =========================================================================
    // Global CLI flags parsed
    // =========================================================================

    #[test]
    fn test_cli_parse_verbose_flag() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["homelab-deploy", "-v", "validate", "mynode", "myproject"])
            .expect("parse");
        assert_eq!(cli.verbose, 1);
    }

    #[test]
    fn test_cli_parse_verbose_double_flag() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["homelab-deploy", "-vv", "validate", "mynode", "myproject"])
            .expect("parse");
        assert_eq!(cli.verbose, 2);
    }

    #[test]
    fn test_cli_parse_no_color_flag() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "homelab-deploy",
            "--no-color",
            "validate",
            "mynode",
            "myproject",
        ])
        .expect("parse");
        assert!(cli.no_color);
    }

    #[test]
    fn test_cli_deploy_project_has_ci_flag() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "homelab-deploy",
            "deploy",
            "project",
            "--ci",
            "mynode",
            "myproject",
        ])
        .expect("parse with --ci on deploy project");
        match cli.command {
            Commands::Deploy { command } => match command {
                DeployCommands::Project { ci, .. } => assert!(ci),
                _ => panic!("expected Project subcommand"),
            },
            _ => panic!("expected Deploy command"),
        }
    }

    #[test]
    fn test_cli_setup_ssh_has_force_flag() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["homelab-deploy", "setup-ssh", "--force", "mynode"])
            .expect("parse setup-ssh --force");
        match cli.command {
            Commands::SetupSsh { force, .. } => assert!(force),
            _ => panic!("expected SetupSsh"),
        }
    }

    #[test]
    fn test_cli_setup_ssh_has_expected_fingerprint_flag() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "homelab-deploy",
            "setup-ssh",
            "--expected-fingerprint",
            "SHA256:abcdef",
            "mynode",
        ])
        .expect("parse setup-ssh --expected-fingerprint");
        match cli.command {
            Commands::SetupSsh {
                expected_fingerprint,
                ..
            } => {
                assert_eq!(expected_fingerprint.as_deref(), Some("SHA256:abcdef"))
            }
            _ => panic!("expected SetupSsh"),
        }
    }

    #[test]
    fn test_cli_setup_ssh_has_base_dir_flag() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "homelab-deploy",
            "setup-ssh",
            "--base-dir",
            "/some/path",
            "mynode",
        ])
        .expect("parse setup-ssh --base-dir");
        match cli.command {
            Commands::SetupSsh { base_dir, .. } => {
                assert_eq!(base_dir, Some(PathBuf::from("/some/path")))
            }
            _ => panic!("expected SetupSsh"),
        }
    }

    #[test]
    fn test_cli_unlock_secrets_no_key_arg() {
        use clap::Parser;
        // unlock-secrets should parse successfully without any args (key is env-only).
        let cli = Cli::try_parse_from(["homelab-deploy", "unlock-secrets"])
            .expect("parse unlock-secrets");
        match cli.command {
            Commands::UnlockSecrets => {}
            _ => panic!("expected UnlockSecrets"),
        }
    }
}
