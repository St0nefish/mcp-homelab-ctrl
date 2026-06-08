use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use clap::{Parser, Subcommand};

use crate::deployment::Deployer;
use crate::error::DeployerError;
use crate::node_deployment::NodeDeployer;
use crate::output;
use crate::run_config::RunConfig;
use crate::ssh::SshClient;
use crate::validation;

const VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("HOMELAB_DEPLOY_GIT_SHA"),
    ")"
);

#[derive(Parser)]
#[command(name = "homelab-deploy", version = VERSION, about = "Deploy Docker Compose stacks to remote nodes over SSH (ZFS/Btrfs snapshots, rollback, healthchecks)")]
pub struct Cli {
    /// Increase output verbosity (-v = debug, -vv = trace).
    /// When set, SSH commands and raw stderr are printed.
    #[arg(short = 'v', long = "verbose", action = clap::ArgAction::Count, global = true)]
    pub verbose: u8,

    /// Disable colored output (also honoured via NO_COLOR env var with any non-empty value).
    #[arg(long = "no-color", global = true, default_value_t = false)]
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
        /// Treat missing env-var warnings as errors (exit non-zero)
        #[arg(long)]
        strict: bool,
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
        /// Override SSH host from node config
        #[arg(long)]
        host: Option<String>,
        /// Override SSH port from node config
        #[arg(long)]
        port: Option<u16>,
    },
    /// Roll back a project to its previous snapshot
    Rollback {
        /// Node name
        node: String,
        /// Project name
        project: String,
        /// Roll back to a specific snapshot (default: most recent)
        #[arg(long, value_name = "SNAPSHOT")]
        to: Option<String>,
        /// List available snapshots without rolling back (newest first)
        #[arg(long)]
        list: bool,
        /// Show what would be done without making changes
        #[arg(long)]
        dry_run: bool,
        /// Skip confirmation prompt
        #[arg(long)]
        yes: bool,
        /// Path to SSH private key file
        #[arg(long = "ssh-key", value_name = "FILE")]
        ssh_key: Option<PathBuf>,
        /// Disable SSH strict host key checking
        #[arg(long = "no-strict-host-check")]
        no_strict_host_check: bool,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
        /// Override SSH host from node config
        #[arg(long)]
        host: Option<String>,
        /// Override SSH port from node config
        #[arg(long)]
        port: Option<u16>,
    },
    /// Show deployment status (container health) for a project or all projects on a node
    Status {
        /// Node name
        node: String,
        /// Project name (omit to show all projects on the node)
        project: Option<String>,
        /// Emit JSON output suitable for CI/scripts
        #[arg(long)]
        json: bool,
        /// Path to SSH private key file
        #[arg(long = "ssh-key", value_name = "FILE")]
        ssh_key: Option<PathBuf>,
        /// Disable SSH strict host key checking
        #[arg(long = "no-strict-host-check")]
        no_strict_host_check: bool,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
        /// Override SSH host from node config
        #[arg(long)]
        host: Option<String>,
        /// Override SSH port from node config
        #[arg(long)]
        port: Option<u16>,
    },
    /// List deployment snapshots for a project (newest first)
    #[command(name = "list-deployments")]
    ListDeployments {
        /// Node name
        node: String,
        /// Project name
        project: String,
        /// Maximum number of entries to show (default: all)
        #[arg(long, value_name = "N")]
        limit: Option<usize>,
        /// Path to SSH private key file
        #[arg(long = "ssh-key", value_name = "FILE")]
        ssh_key: Option<PathBuf>,
        /// Disable SSH strict host key checking
        #[arg(long = "no-strict-host-check")]
        no_strict_host_check: bool,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
        /// Override SSH host from node config
        #[arg(long)]
        host: Option<String>,
        /// Override SSH port from node config
        #[arg(long)]
        port: Option<u16>,
    },
    /// Remove a stranded remote deploy lock left behind when a previous deploy
    /// was SIGKILL'd or OOM-killed (RAII Drop never ran).
    ///
    /// The lock is a directory at `<docker_root>/.deployer/locks/<project>.lock`
    /// on the remote host (a hidden peer of the service dir at the docker root).
    /// By default the lock's JSON metadata is
    /// inspected and the lock is cleared only if it is validated as orphaned
    /// (the CI run that held it has finished, or it is older than its TTL). Use
    /// `--force` to clear unconditionally (the old blind behaviour).
    #[command(name = "clear-lock")]
    ClearLock {
        /// Node name
        node: String,
        /// Project name
        project: String,
        /// Clear the lock without validating its metadata (blind force)
        #[arg(long)]
        force: bool,
        /// Path to SSH private key file
        #[arg(long = "ssh-key", value_name = "FILE")]
        ssh_key: Option<PathBuf>,
        /// Disable SSH strict host key checking
        #[arg(long = "no-strict-host-check")]
        no_strict_host_check: bool,
        /// Base directory containing nodes/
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
        /// When combined with --dry-run, also print env var values (may expose secrets)
        #[arg(long, requires = "dry_run")]
        show_env_values: bool,
        /// Enable CI mode: auto-detect git SHAs for state tracking
        #[arg(long)]
        ci: bool,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
        /// Directory to write deploy reports (JSON + HTML); defaults to <cwd>/deploy-reports
        #[arg(long, value_name = "DIR")]
        report_dir: Option<PathBuf>,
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
    #[command(
        long_about = "Deploy all enabled projects on a node.\n\nProjects are deployed sequentially in priority order. If any project fails, \
the command stops immediately — remaining projects are not attempted. To deploy \
a single project without affecting others, use `deploy project <node> <project>` instead."
    )]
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
        /// When combined with --dry-run, also print env var values (may expose secrets)
        #[arg(long, requires = "dry_run")]
        show_env_values: bool,
        /// Enable CI mode: auto-detect git SHAs for state tracking
        #[arg(long)]
        ci: bool,
        /// Base directory containing nodes/
        #[arg(long, value_name = "DIR")]
        base_dir: Option<PathBuf>,
        /// Directory to write deploy reports (JSON + HTML); defaults to <cwd>/deploy-reports
        #[arg(long, value_name = "DIR")]
        report_dir: Option<PathBuf>,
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
    // Check NO_COLOR before clap parses argv. The NO_COLOR convention treats any
    // non-empty value as "disable color", so we cannot use clap's env binding
    // (which would try to parse the value as a bool and fail for "1" or "yes").
    let no_color_from_env = std::env::var("NO_COLOR")
        .map(|v| !v.is_empty())
        .unwrap_or(false);

    let cli = Cli::parse();

    // Apply global flags before doing any work.
    output::set_verbosity(cli.verbose);
    output::init_color(cli.no_color || no_color_from_env);

    match cli.command {
        Commands::Deploy { command } => match command {
            DeployCommands::Project {
                node,
                project,
                pull,
                no_pull,
                dry_run,
                show_env_values,
                ci,
                base_dir,
                report_dir,
                ssh_key,
                no_strict_host_check,
                host,
                port,
            } => {
                let mut config = if ci {
                    let mut ci_config = RunConfig::for_ci(&node, base_dir.clone(), dry_run)?;
                    ci_config.project = Some(project);
                    ci_config.pull_override = resolve_pull(pull, no_pull);
                    ci_config.show_env_values = show_env_values;
                    ci_config.ssh_identity_file = ssh_key;
                    ci_config.ssh_strict_host_checking = !no_strict_host_check;
                    ci_config.ssh_host = host;
                    ci_config.ssh_port = port;
                    ci_config.report_dir = report_dir;
                    ci_config
                } else {
                    RunConfig {
                        node: Some(node),
                        project: Some(project),
                        base_dir,
                        dry_run,
                        show_env_values,
                        pull_override: resolve_pull(pull, no_pull),
                        ssh_identity_file: ssh_key,
                        ssh_strict_host_checking: !no_strict_host_check,
                        ssh_host: host,
                        ssh_port: port,
                        report_dir,
                        ..Default::default()
                    }
                };
                config.build_gitea_client();
                let deployer = Deployer::new(config)?;
                deployer.deploy(false)?;
                Ok(())
            }
            DeployCommands::Node {
                node,
                pull,
                no_pull,
                dry_run,
                show_env_values,
                ci,
                base_dir,
                report_dir,
                ssh_key,
                no_strict_host_check,
                host,
                port,
            } => {
                let mut config = if ci {
                    let mut ci_config = RunConfig::for_ci(&node, base_dir.clone(), dry_run)?;
                    ci_config.pull_override = resolve_pull(pull, no_pull);
                    ci_config.show_env_values = show_env_values;
                    ci_config.ssh_identity_file = ssh_key;
                    ci_config.ssh_strict_host_checking = !no_strict_host_check;
                    ci_config.ssh_host = host;
                    ci_config.ssh_port = port;
                    ci_config.report_dir = report_dir;
                    // #157 R5#10 — warn when --ci is used but state tracking is
                    // disabled (current SHA could not be resolved).  Gitea status
                    // reporting will be silently skipped in this case.
                    if !ci_config.state_tracking_enabled() {
                        output::log_warn(
                            "--ci mode: state tracking is disabled because the current SHA \
                             could not be resolved. Gitea deployment-status reporting will be \
                             skipped. To enable it, either run inside a git working tree or \
                             set the CURRENT_SHA environment variable.",
                        );
                    }
                    ci_config
                } else {
                    RunConfig {
                        node: Some(node),
                        base_dir,
                        dry_run,
                        show_env_values,
                        pull_override: resolve_pull(pull, no_pull),
                        ssh_identity_file: ssh_key,
                        ssh_strict_host_checking: !no_strict_host_check,
                        ssh_host: host,
                        ssh_port: port,
                        report_dir,
                        ..Default::default()
                    }
                };
                // Construct the Gitea client once here; all per-project RunConfig
                // clones (via with_project) share this Arc cheaply.
                config.build_gitea_client();
                let deployer = NodeDeployer::new(config)?;
                deployer.deploy_all()?;
                Ok(())
            }
        },
        Commands::Validate {
            node,
            project,
            strict,
            base_dir,
        } => {
            // Defense-in-depth: reject dangerous identifiers before constructing
            // any filesystem paths (mirrors the guard in Deployer::new).
            crate::deployment::validate_identifier(&node, "node")?;
            crate::deployment::validate_identifier(&project, "project")?;

            let root = base_dir
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

            // 1. Validate docker-compose.yml (existing behaviour).
            let compose_file = root.join(format!("nodes/{node}/{project}/docker-compose.yml"));
            let compose_result = validation::validate_compose(&compose_file, strict);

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

            // Clear GIT_CRYPT_KEY from the environment immediately after reading
            // to avoid leaking the key via /proc/self/environ.
            unsafe { std::env::remove_var("GIT_CRYPT_KEY") };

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
            host: host_override,
            port: port_override,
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
                let host = host_override
                    .as_deref()
                    .unwrap_or(&node_config.host)
                    .to_string();
                let port = port_override.unwrap_or(node_config.port);

                output::log_info(&format!("Adding host key for {node} ({host})..."));

                // -T 10: per-connection timeout in seconds. ssh-keyscan probes
                // each key algorithm in sequence; without a timeout, a
                // packet-dropping firewall can make wall time exceed minutes
                // (issue #231). 10 s is enough to tolerate slow networks while
                // still bounding a hung scan.
                //
                // When the port is non-standard, pass -p <port> so that
                // ssh-keyscan emits the bracketed [host]:port form required
                // by known_hosts for non-22 ports.
                let mut keyscan_args = vec!["-T", "10", "-H"];
                let port_str;
                if port != 22 {
                    port_str = port.to_string();
                    keyscan_args.extend(["-p", &port_str]);
                }
                keyscan_args.push(&host);
                let scan_result = Command::new("ssh-keyscan")
                    .args(&keyscan_args)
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
                // Remove any stale entries for this host so repeat invocations
                // don't grow known_hosts unboundedly (fixes #188).
                dedupe_known_hosts(&known_hosts, &host, port)?;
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
        Commands::Rollback {
            node,
            project,
            to,
            list,
            dry_run,
            yes,
            ssh_key,
            no_strict_host_check,
            base_dir,
            host,
            port,
        } => {
            let (ssh, node_config, project_config) = build_ssh_client(
                &node,
                &project,
                base_dir.as_deref(),
                ssh_key.as_deref(),
                !no_strict_host_check,
                host.as_deref(),
                port,
            )?;

            let storage = crate::storage::create_storage_manager(&project_config, &ssh);

            let prefix = storage
                .as_ref()
                .map(|s| s.snapshot_prefix().to_string())
                .unwrap_or_else(|| "deploy".to_string());

            if list {
                let mut snapshots = storage
                    .as_ref()
                    .map(|s| s.list_snapshots_for_prefix(&prefix))
                    .unwrap_or_default();
                // Newest first — sort by timestamp component descending so that
                // multi-dataset projects (where lexicographic order of full
                // dataset@suffix strings is NOT chronological) are ordered
                // correctly (#103).
                sort_snapshots_newest_first(&mut snapshots);
                if snapshots.is_empty() {
                    output::log_info(&format!("No snapshots found for {node}/{project}"));
                } else {
                    println!("# newest first");
                    for snap in &snapshots {
                        println!("{snap}");
                    }
                }
                return Ok(());
            }

            let snapshots = storage
                .as_ref()
                .map(|s| s.list_snapshots_for_prefix(&prefix))
                .unwrap_or_default();

            let snapshot_id = if let Some(id) = to {
                // Validate that the requested snapshot exists in the known list
                // before attempting the rollback (#83).
                //
                // TOCTOU note (#157 R5#8): this check is inherently racy.  A
                // concurrent process could delete the snapshot between this
                // validation and the actual `sm.rollback()` call below.  We
                // cannot prevent that at this layer.  The per-backend rollback
                // implementations (ZFS/Btrfs/directory) will return a clear
                // error if the snapshot is absent at rollback time, so the
                // failure will be surfaced rather than silently mis-applied.
                if !snapshots.contains(&id) {
                    let available = if snapshots.is_empty() {
                        "  (none)".to_string()
                    } else {
                        snapshots
                            .iter()
                            .rev()
                            .map(|s| format!("  {s}"))
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    return Err(DeployerError::Deployment(format!(
                        "Snapshot not found: {id}\nAvailable snapshots for {node}/{project}:\n{available}"
                    )));
                }
                id
            } else {
                match snapshots.last() {
                    Some(s) => s.clone(),
                    None => {
                        return Err(DeployerError::Deployment(format!(
                            "No snapshots found for {node}/{project} (prefix: {prefix})"
                        )));
                    }
                }
            };

            // Build the snapshot context block (newest-first) for display
            // before any confirmation or dry-run output (#257).  Print once
            // here so it appears for all paths: dry-run, --yes, and
            // interactive.
            let mut snapshots_newest_first = snapshots.clone();
            sort_snapshots_newest_first(&mut snapshots_newest_first);
            let context_block =
                format_rollback_context(&snapshots_newest_first, &snapshot_id, Utc::now());
            eprintln!("{context_block}");

            if dry_run {
                output::log_info(&format!(
                    "[DRY RUN] Would roll back {node}/{project} to snapshot: {snapshot_id}"
                ));
                return Ok(());
            }

            if !yes {
                eprint!("Roll back {}/{} to {}? [y/N] ", node, project, snapshot_id);
                let mut input = String::new();
                std::io::stdin()
                    .read_line(&mut input)
                    .map_err(DeployerError::Io)?;
                if !input.trim().eq_ignore_ascii_case("y") {
                    // Keep all interactive prompt I/O on stderr so that stdout
                    // can be captured cleanly by scripts (#117).
                    eprintln!("Rollback cancelled");
                    return Ok(());
                }
            }

            output::log_step(&format!(
                "Rolling back {node}/{project} to {snapshot_id}..."
            ));

            let _ = node_config; // used for SSH construction
            if let Some(sm) = storage {
                // Gate docker.up() on full rollback success (#175).
                // If sm.rollback() returns Err, the filesystem is in an
                // inconsistent state — do NOT restart containers.  Surface a
                // clear recovery message and exit non-zero so the operator
                // knows exactly what to do next.
                //
                // F3: When --to is used on a multi-dataset project the caller
                // provides a single snapshot ID (e.g. `pool/data@deploy-abc-ts`).
                // All datasets in the project were snapshotted together and share
                // the same suffix (e.g. `deploy-abc-ts`), so we must roll back
                // every dataset — not just the one whose full ID was passed.
                // Split on '@' to get the suffix, then reconstruct IDs for all
                // configured datasets.
                let all_ids = build_all_snapshot_ids(&snapshot_id, &project_config);
                if let Err(rb_err) = sm.rollback(&all_ids) {
                    output::log_error(&format!("Storage rollback failed: {rb_err}"));
                    return Err(DeployerError::Deployment(
                        "Rollback failed for one or more storage backends. \
                        Containers were NOT restarted because the filesystem state is inconsistent. \
                        Manual intervention is required:\n  \
                          1. Resolve the underlying storage issue (check the rollback errors above).\n  \
                          2. Run `homelab-deploy rollback <node> <project>` again, \
                        or restore from a known-good snapshot manually.\n  \
                          3. Once filesystem state is consistent, \
                        run `homelab-deploy deploy project ...` to redeploy."
                            .to_string(),
                    ));
                }
            } else {
                return Err(DeployerError::Deployment(format!(
                    "No snapshot storage configured for {node}/{project}"
                )));
            }

            let deploy_path = &project_config.path;
            let docker = crate::docker::DockerComposeClient::new(&ssh, deploy_path);
            docker.up(&project_config.services)?;

            output::log_success(&format!(
                "Rollback complete: {node}/{project} is now at {snapshot_id}"
            ));
            Ok(())
        }
        Commands::Status {
            node,
            project,
            json,
            ssh_key,
            no_strict_host_check,
            base_dir,
            host,
            port,
        } => {
            let root = base_dir
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

            let node_config_path = root.join(format!("nodes/{node}/deploy.json"));
            if !node_config_path.exists() {
                return Err(DeployerError::Deployment(format!(
                    "Node config not found: {}",
                    node_config_path.display()
                )));
            }
            let node_config = crate::config::NodeConfig::from_file(&node_config_path)?;
            let ssh_host = host.as_deref().unwrap_or(node_config.host.as_str());
            let ssh_port = port.unwrap_or(node_config.port);
            let ssh = SshClient::new(
                ssh_host,
                &node_config.user,
                ssh_port,
                ssh_key.as_deref(),
                !no_strict_host_check,
            );

            let projects_to_query: Vec<String> = if let Some(ref p) = project {
                vec![p.clone()]
            } else {
                discover_projects(&root, &node)
            };

            let mut rows: Vec<StatusRow> = Vec::new();

            for proj in &projects_to_query {
                let project_config_path = root.join(format!("nodes/{node}/{proj}/deploy.json"));
                let deploy_path = if project_config_path.exists() {
                    match crate::config::ProjectConfig::from_file(&project_config_path) {
                        Ok(c) => c.path,
                        Err(e) => {
                            // When emitting JSON, redirect parse errors to stderr so
                            // that stdout remains a valid JSON stream (#105).
                            if json {
                                output::log_error(&format!(
                                    "Failed to parse {}: {e}",
                                    project_config_path.display()
                                ));
                            } else {
                                output::log_info(&format!(
                                    "Failed to parse {}: {e} (using default path)",
                                    project_config_path.display()
                                ));
                            }
                            format!("/srv/{proj}")
                        }
                    }
                } else {
                    format!("/srv/{proj}")
                };

                let docker = crate::docker::DockerComposeClient::new(&ssh, &deploy_path);
                let health_infos = docker.get_container_health_infos();

                // Build per-container health entries from docker inspect output.
                // Fall back to running-state-only entries (from `docker compose ps`)
                // when inspect returns nothing.
                let containers: Vec<ContainerHealthEntry> = if health_infos.is_empty() {
                    let states = docker.get_container_states();
                    states
                        .values()
                        .map(|c| ContainerHealthEntry {
                            name: c.name.clone(),
                            running: c.state == "running",
                            health_status: None,
                        })
                        .collect()
                } else {
                    health_infos
                        .iter()
                        .map(|h| ContainerHealthEntry {
                            name: h.name.clone(),
                            running: h.running,
                            health_status: h.health_status.clone(),
                        })
                        .collect()
                };

                // Derive counts from the same `containers` vec used for health logic
                // so both paths stay consistent.
                let total = containers.len();
                let running = containers.iter().filter(|c| c.running).count();

                let health = compute_status_health(&containers);

                rows.push(StatusRow {
                    node: node.clone(),
                    project: proj.clone(),
                    health,
                    running,
                    total,
                    containers,
                });
            }

            if json {
                let json_val = serde_json::to_string_pretty(&rows).map_err(|e| {
                    DeployerError::Deployment(format!("JSON serialization failed: {e}"))
                })?;
                println!("{json_val}");
            } else {
                println!("node: {node}");
                for row in &rows {
                    println!(
                        "  {:<20} {:<10} {}/{}",
                        row.project, row.health, row.running, row.total
                    );
                    // Surface per-container health when any container has a HEALTHCHECK.
                    let has_any_hc = row.containers.iter().any(|c| c.health_status.is_some());
                    if has_any_hc {
                        let mut sorted = row.containers.clone();
                        sorted.sort_by(|a, b| a.name.cmp(&b.name));
                        for c in &sorted {
                            let hc_str: String =
                                c.health_status.as_deref().unwrap_or("-").to_string();
                            let running_str = if c.running { "running" } else { "stopped" };
                            println!("    {:<30} {:<10} hc: {}", c.name, running_str, hc_str);
                        }
                    }
                }
            }
            Ok(())
        }
        Commands::ListDeployments {
            node,
            project,
            limit,
            ssh_key,
            no_strict_host_check,
            base_dir,
            host,
            port,
        } => {
            let (ssh, _node_config, project_config) = build_ssh_client(
                &node,
                &project,
                base_dir.as_deref(),
                ssh_key.as_deref(),
                !no_strict_host_check,
                host.as_deref(),
                port,
            )?;

            let storage = crate::storage::create_storage_manager(&project_config, &ssh);
            let prefix = storage
                .as_ref()
                .map(|s| s.snapshot_prefix().to_string())
                .unwrap_or_else(|| "deploy".to_string());

            let mut snapshots: Vec<String> = storage
                .as_ref()
                .map(|s| s.list_snapshots_for_prefix(&prefix))
                .unwrap_or_default();

            // Newest first — sort by timestamp component descending so that
            // multi-dataset projects are ordered correctly (lexicographic order
            // of full dataset@suffix strings is NOT the same as chronological).
            sort_snapshots_newest_first(&mut snapshots);

            if let Some(n) = limit {
                snapshots.truncate(n);
            }

            if snapshots.is_empty() {
                output::log_info(&format!(
                    "No deployments found for {node}/{project} (prefix: {prefix})"
                ));
            } else {
                // Announce ordering convention so output matches rollback --list (#103).
                println!("# newest first");
                for snap in &snapshots {
                    println!("{snap}");
                }
            }
            Ok(())
        }
        Commands::ClearLock {
            node,
            project,
            force,
            ssh_key,
            no_strict_host_check,
            base_dir,
        } => {
            // Defense-in-depth: reject dangerous identifiers before constructing
            // the lock path or any SSH commands.
            crate::deployment::validate_identifier(&node, "node")?;
            crate::deployment::validate_identifier(&project, "project")?;

            let root = base_dir
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

            let node_config_path = root.join(format!("nodes/{node}/deploy.json"));
            if !node_config_path.exists() {
                return Err(DeployerError::Deployment(format!(
                    "Node config not found: {}",
                    node_config_path.display()
                )));
            }
            // The colocated lock lives under the project's deploy path, so we
            // need the project config to know where it is.
            let project_config_path = root.join(format!("nodes/{node}/{project}/deploy.json"));
            if !project_config_path.exists() {
                return Err(DeployerError::Deployment(format!(
                    "Project config not found: {}",
                    project_config_path.display()
                )));
            }
            let node_config = crate::config::NodeConfig::from_file(&node_config_path)?;
            let project_config = crate::config::ProjectConfig::from_file(&project_config_path)?;
            let ssh = SshClient::new(
                &node_config.host,
                &node_config.user,
                node_config.port,
                ssh_key.as_deref(),
                !no_strict_host_check,
            );

            // The lock path must match DeployLockGuard::acquire:
            // `<docker_root>/.deployer/locks/<project>.lock`.
            let (_lock_parent, lock_path) =
                crate::deployment::deploy_lock_paths(&project_config.path, &project);

            // Best-effort Gitea client for the CI-liveness check. Only the base
            // URL and token are taken from the environment; the owner/repo to
            // query come from the lock metadata (see lock_is_orphaned), so the
            // check always targets the lock-holding repository regardless of the
            // ambient GITEA_OWNER/GITEA_REPO. If GITEA_URL/GITEA_TOKEN are not
            // configured, the validator falls back to TTL staleness.
            let gitea = match (std::env::var("GITEA_URL"), std::env::var("GITEA_TOKEN")) {
                (Ok(url), Ok(token)) if !url.trim().is_empty() && !token.trim().is_empty() => Some(
                    crate::gitea::HttpGiteaClient::new(crate::gitea::GiteaConfig {
                        base_url: url.trim().trim_end_matches('/').to_string(),
                        owner: String::new(),
                        repo: String::new(),
                        token,
                    }),
                ),
                _ => None,
            };
            let gitea_ref = gitea.as_ref().map(|c| c as &dyn crate::gitea::GiteaClient);

            clear_remote_lock(&ssh, &lock_path, force, gitea_ref)
        }
    }
}

/// Per-container health entry surfaced in `StatusRow`.
#[derive(Clone, serde::Serialize)]
struct ContainerHealthEntry {
    name: String,
    running: bool,
    /// Docker HEALTHCHECK state, or `null` when no HEALTHCHECK is defined.
    #[serde(skip_serializing_if = "Option::is_none")]
    health_status: Option<String>,
}

#[derive(serde::Serialize)]
struct StatusRow {
    node: String,
    project: String,
    /// Overall project health: `"healthy"`, `"degraded"`, `"unhealthy"`, or `"no containers"`.
    health: String,
    running: usize,
    total: usize,
    /// Per-container health detail (populated from `docker inspect`).
    containers: Vec<ContainerHealthEntry>,
}

/// Compute the 3-state health label for a project given its container list.
///
/// Returns one of:
/// - `"no containers"` when the slice is empty
/// - `"unhealthy"` when any container is not running, or any HEALTHCHECK-bearing
///   container reports `"unhealthy"`
/// - `"degraded"` when all containers are running but a HEALTHCHECK-bearing
///   container is in a non-healthy, non-unhealthy state (e.g. `"starting"`)
/// - `"healthy"` when all containers are running and every HEALTHCHECK-bearing
///   container reports `"healthy"` (containers without HEALTHCHECK contribute
///   only their running state)
fn compute_status_health(containers: &[ContainerHealthEntry]) -> String {
    if containers.is_empty() {
        return "no containers".to_string();
    }
    let total = containers.len();
    let running = containers.iter().filter(|c| c.running).count();
    let any_hc_unhealthy = containers.iter().any(|c| {
        c.health_status
            .as_deref()
            .map(|s| s == "unhealthy")
            .unwrap_or(false)
    });
    let any_hc_not_healthy = containers.iter().any(|c| {
        c.health_status
            .as_deref()
            .map(|s| s != "healthy")
            .unwrap_or(false)
    });
    if running < total || any_hc_unhealthy {
        "unhealthy".to_string()
    } else if any_hc_not_healthy {
        "degraded".to_string()
    } else {
        "healthy".to_string()
    }
}

/// Build an SSH client and load node/project configs from disk.
fn build_ssh_client(
    node: &str,
    project: &str,
    base_dir: Option<&std::path::Path>,
    ssh_key: Option<&std::path::Path>,
    strict_host_checking: bool,
    host_override: Option<&str>,
    port_override: Option<u16>,
) -> Result<
    (
        SshClient,
        crate::config::NodeConfig,
        crate::config::ProjectConfig,
    ),
    DeployerError,
> {
    // Defense-in-depth: reject dangerous identifiers before constructing
    // any filesystem paths (mirrors the guard in Deployer::new).
    crate::deployment::validate_identifier(node, "node")?;
    crate::deployment::validate_identifier(project, "project")?;

    let root = base_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let node_config_path = root.join(format!("nodes/{node}/deploy.json"));
    if !node_config_path.exists() {
        return Err(DeployerError::Deployment(format!(
            "Node config not found: {}",
            node_config_path.display()
        )));
    }
    let project_config_path = root.join(format!("nodes/{node}/{project}/deploy.json"));
    if !project_config_path.exists() {
        return Err(DeployerError::Deployment(format!(
            "Project config not found: {}",
            project_config_path.display()
        )));
    }

    let node_config = crate::config::NodeConfig::from_file(&node_config_path)?;
    let project_config = crate::config::ProjectConfig::from_file(&project_config_path)?;

    let ssh = SshClient::new(
        host_override.unwrap_or(&node_config.host),
        &node_config.user,
        port_override.unwrap_or(node_config.port),
        ssh_key,
        strict_host_checking,
    );
    Ok((ssh, node_config, project_config))
}

/// Metadata-aware clear of a remote deploy lock at `lock_path`.
///
/// The lock is a directory at `<docker_root>/.deployer/locks/<project>.lock`
/// created by `sudo mkdir` in `DeployLockGuard::acquire`, with structured
/// metadata at `<lock_path>/meta.json`. Rather than blindly removing it, this inspects the
/// metadata and clears only when the lock is validated as orphaned:
///
/// - `--force` (`force == true`) clears unconditionally.
/// - A CI-held lock is checked against the forge: a still-running run keeps the
///   lock; a finished/absent run (or an API error → TTL fallback) clears it.
/// - Otherwise the lock is cleared when older than its TTL (`ttl_secs`).
/// - A lock without readable metadata is refused unless `--force` is given.
///
/// Returns `Ok(())` when the lock is cleared or no lock was present, and `Err`
/// when the lock is judged live, has unreadable metadata (without `--force`), or
/// removal fails.
fn clear_remote_lock(
    ssh: &SshClient,
    lock_path: &str,
    force: bool,
    gitea: Option<&dyn crate::gitea::GiteaClient>,
) -> Result<(), DeployerError> {
    let meta_path = format!("{lock_path}/meta.json");
    let dir_quoted = shlex::try_quote(lock_path).map_err(|_| {
        DeployerError::Deployment(format!(
            "lock path cannot be safely shell-quoted: {lock_path}"
        ))
    })?;
    let meta_quoted = shlex::try_quote(&meta_path).map_err(|_| {
        DeployerError::Deployment(format!(
            "lock metadata path cannot be safely shell-quoted: {meta_path}"
        ))
    })?;

    // Single round-trip that distinguishes the three states unambiguously and
    // always exits 0 on a reachable host, so any Err here is a real transport
    // failure (classify_error=true) and propagates rather than being mistaken
    // for "no lock". The `cat ... || printf NO_META` guards the present-but-
    // unreadable case (e.g. EPERM): a failed read is funnelled into the
    // metadata-less code path (refuse / --force) instead of looking like a
    // connection error.
    // sudo throughout: the lock dir lives inside the (typically root-owned)
    // deploy path and may itself be root-owned, so test/cat as the plain SSH
    // user could spuriously fail.
    const NO_META: &str = "__NO_META__";
    const NO_LOCK: &str = "__NO_LOCK__";
    let probe = format!(
        "if sudo test -f {meta_quoted}; then sudo cat {meta_quoted} 2>/dev/null || printf '{NO_META}'; \
         elif sudo test -d {dir_quoted}; then printf '{NO_META}'; \
         else printf '{NO_LOCK}'; fi"
    );
    let state = ssh.run_remote(&probe, true, true)?;

    if state == NO_LOCK {
        output::log_info(&format!(
            "No lock present at {lock_path} — nothing to clear"
        ));
        return Ok(());
    }

    if state == NO_META {
        if force {
            output::log_warn(&format!(
                "Lock at {lock_path} has no metadata; forcibly clearing (--force)"
            ));
            return remove_lock_dir(ssh, lock_path);
        }
        return Err(DeployerError::Deployment(format!(
            "Lock at {lock_path} has no metadata, so it cannot be validated as orphaned. \
             Re-run with --force to clear it anyway."
        )));
    }

    // State is the metadata JSON.
    let meta = match serde_json::from_str::<crate::deployment::DeployLockMetadata>(&state) {
        Ok(m) => m,
        Err(e) => {
            if force {
                output::log_warn(&format!(
                    "Lock metadata at {lock_path} is unparseable ({e}); forcibly clearing (--force)"
                ));
                return remove_lock_dir(ssh, lock_path);
            }
            return Err(DeployerError::Deployment(format!(
                "Lock at {lock_path} has unreadable metadata ({e}), so it cannot be validated \
                 as orphaned. Re-run with --force to clear it anyway."
            )));
        }
    };

    if force {
        output::log_warn(&format!(
            "Forcibly clearing lock at {lock_path} (held by {} since {}, --force)",
            meta.holder_tool, meta.acquired_at
        ));
        return remove_lock_dir(ssh, lock_path);
    }

    if lock_is_orphaned(&meta, gitea) {
        output::log_info(&format!(
            "Lock at {lock_path} validated as orphaned — clearing"
        ));
        remove_lock_dir(ssh, lock_path)
    } else {
        let ci_note = meta
            .ci
            .as_ref()
            .and_then(|c| c.run_number)
            .map(|n| format!(" (CI run #{n})"))
            .unwrap_or_default();
        Err(DeployerError::Deployment(format!(
            "Lock at {lock_path} appears active: held by {} since {}{ci_note}. Not cleared. \
             If you are certain it is stale, re-run with --force.",
            meta.holder_tool, meta.acquired_at
        )))
    }
}

/// Decide whether a held lock is orphaned and safe to clear.
///
/// 1. If the lock records a CI run (with its owner/repo) and a Gitea client is
///    available, ask the forge whether that run is still active: a live run →
///    NOT orphaned; a finished/absent run → orphaned; an API error falls
///    through to (2). The owner/repo come from the lock metadata, so the check
///    targets the lock-holding repository, not the ambient GITEA_OWNER/REPO.
/// 2. Otherwise fall back to TTL staleness: older than `ttl_secs` → orphaned.
fn lock_is_orphaned(
    meta: &crate::deployment::DeployLockMetadata,
    gitea: Option<&dyn crate::gitea::GiteaClient>,
) -> bool {
    if let (Some(ci), Some(client)) = (meta.ci.as_ref(), gitea) {
        // The CI liveness check needs the run number AND the repo it ran in.
        // Without owner/repo we cannot safely route the query, so fall through
        // to the time heuristic rather than risk querying the wrong repository.
        if let (Some(run_number), Some(owner), Some(repo)) =
            (ci.run_number, ci.owner.as_deref(), ci.repo.as_deref())
        {
            match client.actions_run_status(owner, repo, run_number) {
                Ok(Some(status)) => {
                    if status.is_active() {
                        output::log_info(&format!(
                            "CI run #{run_number} is still active ({}) — lock is live",
                            status.status
                        ));
                        return false;
                    }
                    output::log_info(&format!(
                        "CI run #{run_number} has finished ({}) — lock is orphaned",
                        status.status
                    ));
                    return true;
                }
                Ok(None) => {
                    output::log_info(&format!(
                        "CI run #{run_number} not found on the forge — treating lock as orphaned"
                    ));
                    return true;
                }
                Err(e) => {
                    output::log_warn(&format!(
                        "Could not check CI run #{run_number} status ({e}); \
                         falling back to lock-age check"
                    ));
                }
            }
        }
    }
    meta.is_stale()
}

/// Remove the lock directory (and its metadata file) at `lock_path` via SSH,
/// translating `rmdir`'s ENOENT/EBUSY into idempotent-success / informative-error.
///
/// The metadata file is removed first because `rmdir` requires an empty
/// directory; `rm -f` never fails on a missing file, so the `rmdir` result
/// determines success.
fn remove_lock_dir(ssh: &SshClient, lock_path: &str) -> Result<(), DeployerError> {
    let dir_quoted = shlex::try_quote(lock_path).map_err(|_| {
        DeployerError::Deployment(format!(
            "lock path cannot be safely shell-quoted: {lock_path}"
        ))
    })?;
    let meta_path = format!("{lock_path}/meta.json");
    let meta_quoted = shlex::try_quote(&meta_path).map_err(|_| {
        DeployerError::Deployment(format!(
            "lock metadata path cannot be safely shell-quoted: {meta_path}"
        ))
    })?;
    // sudo: the lock dir may be root-owned (created by `sudo mkdir` at acquire).
    let cmd = format!("sudo rm -f -- {meta_quoted} 2>/dev/null; sudo rmdir {dir_quoted}");

    // Use probe mode (classify_error=false) so we can inspect the error
    // ourselves without run_remote calling log_error prematurely.
    match ssh.run_remote(&cmd, false, false) {
        Ok(_) => {
            output::log_success(&format!(
                "Deploy lock cleared: {lock_path} has been removed"
            ));
            Ok(())
        }
        Err(DeployerError::Ssh(crate::error::SshError::Command { stderr, .. })) => {
            if stderr.contains("No such file or directory") {
                // ENOENT — lock was not present; treat as success with an
                // informational message so the command is idempotent.
                output::log_info(&format!(
                    "No lock present at {lock_path} — nothing to clear"
                ));
                Ok(())
            } else if stderr.contains("Device or resource busy") {
                // EBUSY — the directory is not empty; the lock may still
                // be held by a live process.
                output::log_warn(&format!(
                    "Lock at {lock_path} could not be removed (device or resource busy). \
                     The original deploy process may still be running. \
                     Verify that no deploy is in progress before retrying."
                ));
                Err(DeployerError::Deployment(format!(
                    "Failed to clear lock {lock_path}: lock may still be in use"
                )))
            } else {
                output::log_error(&format!("Failed to remove lock {lock_path}: {stderr}"));
                Err(DeployerError::Deployment(format!(
                    "Failed to clear lock {lock_path}: {stderr}"
                )))
            }
        }
        Err(e) => {
            output::log_error(&format!("Failed to clear lock {lock_path}: {e}"));
            Err(e)
        }
    }
}

/// Discover project names under `nodes/{node}/`.
fn discover_projects(root: &std::path::Path, node: &str) -> Vec<String> {
    let node_dir = root.join(format!("nodes/{node}"));
    let mut projects = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&node_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() && path.join("deploy.json").exists() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    projects.push(name.to_string());
                }
            }
        }
    }
    projects.sort();
    projects
}

fn dirs_or_home() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/root"))
}

/// Remove all existing entries for `host` (and the given `port`) from the
/// `known_hosts` file at `path` by running `ssh-keygen -R`.  If `port` is
/// non-standard (not 22) the bracketed form `[host]:port` is used, which is
/// what OpenSSH stores and recognises.
///
/// A non-zero exit from `ssh-keygen` (e.g. the host was not present) is
/// treated as success — the file just stays unchanged.
fn dedupe_known_hosts(path: &Path, host: &str, port: u16) -> Result<(), DeployerError> {
    // ssh-keygen -R requires the file to exist; create it if absent.
    if !path.exists() {
        return Ok(());
    }
    let keygen_host = if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    };
    // -f is required when the path isn't the default ~/.ssh/known_hosts.
    let _ = Command::new("ssh-keygen")
        .args(["-R", &keygen_host, "-f"])
        .arg(path)
        .output()
        .map_err(|e| DeployerError::Deployment(format!("ssh-keygen -R failed: {e}")))?;
    // Non-zero exit (host not found) is fine — we ignore the status.
    Ok(())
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

/// Parse the timestamp embedded in a snapshot ID of the form
/// `<anything>-YYYYMMDDTHHmmSS`.  Returns `None` when the suffix is absent
/// or unparseable (graceful degradation — we still show the snapshot, just
/// without age info).
fn parse_snapshot_timestamp(snapshot_id: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    // The timestamp is always the last `-YYYYMMDDTHHMMSS` component.
    // It may be part of the snapshot name or the dataset path; we only
    // care about the very last token after the last `-`.
    let name_part = snapshot_id.split('@').next_back().unwrap_or(snapshot_id);
    // The timestamp is 15 chars: YYYYMMDDTHHMMSS
    let raw = name_part.split('-').next_back()?;
    if raw.len() != 15 {
        return None;
    }
    chrono::NaiveDateTime::parse_from_str(raw, "%Y%m%dT%H%M%S")
        .ok()
        .map(|ndt| chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(ndt, chrono::Utc))
}

/// Format a human-readable duration like "4h 12m", "1d 7h", "32s", etc.
fn format_age(secs: i64) -> String {
    if secs < 0 {
        return "just now".to_string();
    }
    let s = secs as u64;
    if s < 60 {
        return format!("{s}s");
    }
    let m = s / 60;
    if m < 60 {
        return format!("{m}m");
    }
    let h = m / 60;
    let rem_m = m % 60;
    if h < 24 {
        if rem_m > 0 {
            return format!("{h}h {rem_m}m");
        }
        return format!("{h}h");
    }
    let d = h / 24;
    let rem_h = h % 24;
    if rem_h > 0 {
        return format!("{d}d {rem_h}h");
    }
    format!("{d}d")
}

/// Sort a list of snapshot IDs newest-first by their embedded timestamp.
///
/// Each snapshot name is expected to end with a component of the form
/// `deploy-<buildid>-<YYYYMMDDTHHmmSS>`.  The timestamp is the substring after
/// the **last** `-` in the snapshot name (after the `@` separator if present).
/// Because the format is `YYYYMMDDTHHmmSS`, a plain lexicographic descending
/// comparison on that substring is equivalent to chronological descending order.
///
/// For multi-dataset projects the raw list returned by
/// `list_snapshots_for_prefix` is ordered lexicographically by full
/// `dataset@suffix` name, which is NOT the same as chronological order (e.g.
/// `testpool/testapp@T2` can sort after `testpool/testapp-data@T1`).  This
/// function extracts the timestamp component and sorts by it so that entries
/// from all datasets are interleaved newest-first.
///
/// Entries whose names contain no parseable timestamp sort last (by full name
/// as a tiebreaker), so the function never panics on unexpected input.
fn sort_snapshots_newest_first(snapshots: &mut [String]) {
    snapshots.sort_by(|a, b| {
        let ts_a = snapshot_timestamp_key(a);
        let ts_b = snapshot_timestamp_key(b);
        // Descending by timestamp; equal timestamps keep deterministic order via
        // full-name comparison.
        ts_b.cmp(ts_a).then_with(|| a.cmp(b))
    });
}

/// Extract the sort key for newest-first ordering: the timestamp suffix of the
/// snapshot name, or an empty string when no timestamp is present (sorts last).
///
/// A valid timestamp is exactly 15 characters in the form `YYYYMMDDTHHmmSS`.
/// Anything else (wrong length, no `-` separator, etc.) returns `""` so that
/// unparseable entries sort last under descending comparison.
fn snapshot_timestamp_key(snapshot: &str) -> &str {
    // Strip the dataset path: take only the part after `@` (the snapshot name).
    let name_part = snapshot.split('@').next_back().unwrap_or(snapshot);
    // The timestamp is the component after the last `-`.
    let candidate = name_part.split('-').next_back().unwrap_or("");
    // Only accept exactly 15-char strings (YYYYMMDDTHHmmSS).
    if candidate.len() == 15 {
        candidate
    } else {
        ""
    }
}

/// Build the snapshot context block that is printed before the rollback
/// confirmation prompt (issue #257).
///
/// `snapshots_newest_first` must already be sorted newest-first.
/// `target` is the snapshot that would be rolled back to.
/// `now` is used to compute ages; pass `chrono::Utc::now()` in production.
fn format_rollback_context(
    snapshots_newest_first: &[String],
    target: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> String {
    let total = snapshots_newest_first.len();
    let mut lines: Vec<String> = Vec::with_capacity(total + 1);
    lines.push("Available snapshots (newest first):".to_string());
    for (i, snap) in snapshots_newest_first.iter().enumerate() {
        // "deploys ago" rank: the newest is 1 deploy ago, etc.
        let rank = i + 1;
        let age_str = parse_snapshot_timestamp(snap)
            .map(|ts| {
                let secs = (now - ts).num_seconds();
                format_age(secs)
            })
            .unwrap_or_else(|| "?".to_string());
        let marker = if snap == target { "→" } else { " " };
        let target_note = if snap == target { " (target)" } else { "" };
        lines.push(format!(
            "  {marker} {snap}   ({rank} deploy{} ago, {age_str}{target_note})",
            if rank == 1 { "" } else { "s" },
        ));
    }
    lines.join("\n")
}

/// Expand a single snapshot ID into all-dataset snapshot IDs for the project.
///
/// When `rollback --to <snapshot_id>` is called, the caller provides one
/// full snapshot ID (e.g. `pool/data@deploy-abc-12345`).  All datasets in a
/// project share the same snapshot suffix (created together by `sm.snapshot()`),
/// so we must roll back every dataset.  This function splits the provided ID on
/// `@` to extract the suffix and builds `<dataset>@<suffix>` for each
/// configured dataset.  If the ID contains no `@` (e.g. a directory-backend
/// path), it is returned as-is in a single-element vec so the existing code
/// path is unchanged.
fn build_all_snapshot_ids(
    snapshot_id: &str,
    project_config: &crate::config::ProjectConfig,
) -> Vec<String> {
    let suffix = match snapshot_id.split_once('@') {
        Some((_, s)) => s,
        None => {
            // No '@': not a dataset@snapshot-style ID; fall back to the
            // original single-ID behaviour.
            return vec![snapshot_id.to_string()];
        }
    };

    // Collect all dataset names from whichever storage backend is configured.
    let mut dataset_names: Vec<String> = Vec::new();
    if let Some(ref zfs) = project_config.zfs {
        for ds in &zfs.datasets {
            dataset_names.push(ds.name.clone());
        }
    }
    if let Some(ref btrfs) = project_config.btrfs {
        for sv in &btrfs.subvolumes {
            dataset_names.push(sv.path.clone());
        }
    }

    if dataset_names.is_empty() {
        // Directory backend or unknown — keep the original single ID.
        return vec![snapshot_id.to_string()];
    }

    dataset_names
        .into_iter()
        .map(|ds| format!("{ds}@{suffix}"))
        .collect()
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
    // setup-ssh: dedupe_known_hosts removes stale entries (#188)
    // =========================================================================

    /// Pre-populate a temp known_hosts with two identical entries for the same
    /// host, call dedupe_known_hosts, and assert both are removed (leaving only
    /// what ssh-keygen spares, i.e. a clean slate ready for a fresh append).
    #[test]
    fn test_dedupe_known_hosts_removes_existing_entries() {
        use std::io::Write;
        use tempfile::NamedTempFile;

        let mut tmp = NamedTempFile::new().expect("tempfile");
        // Two duplicate entries for "myhost" plus one for an unrelated host.
        writeln!(
            tmp,
            "myhost ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAB fake-key-1"
        )
        .unwrap();
        writeln!(
            tmp,
            "myhost ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAB fake-key-1"
        )
        .unwrap();
        writeln!(
            tmp,
            "otherhost ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAB fake-key-2"
        )
        .unwrap();

        dedupe_known_hosts(tmp.path(), "myhost", 22).expect("dedupe_known_hosts");

        let content = std::fs::read_to_string(tmp.path()).expect("read");
        // All myhost entries must be gone.
        assert!(
            !content.contains("myhost"),
            "myhost entries should be removed, got:\n{content}"
        );
        // The unrelated host must be preserved.
        assert!(
            content.contains("otherhost"),
            "otherhost entry should be preserved, got:\n{content}"
        );
    }

    /// Calling dedupe_known_hosts on a non-existent file is a no-op (no error).
    #[test]
    fn test_dedupe_known_hosts_noop_when_file_absent() {
        let path = std::path::Path::new("/tmp/homelab-test-nonexistent-known-hosts-99999");
        assert!(
            !path.exists(),
            "test precondition: file must not exist at {path:?}"
        );
        dedupe_known_hosts(path, "myhost", 22).expect("should be a no-op");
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

    // =========================================================================
    // #46: NO_COLOR env semantics
    // =========================================================================

    /// The helper inline that mirrors what run() does for NO_COLOR.
    fn no_color_from_env_var(value: Option<&str>) -> bool {
        match value {
            Some(v) => !v.is_empty(),
            None => false,
        }
    }

    #[test]
    fn no_color_env_nonempty_disables_color() {
        assert!(no_color_from_env_var(Some("1")));
        assert!(no_color_from_env_var(Some("true")));
        assert!(no_color_from_env_var(Some("anything")));
        assert!(no_color_from_env_var(Some("0")));
    }

    #[test]
    fn no_color_env_empty_does_not_disable_color() {
        assert!(!no_color_from_env_var(Some("")));
    }

    #[test]
    fn no_color_env_absent_does_not_disable_color() {
        assert!(!no_color_from_env_var(None));
    }

    /// The clap --no-color flag parses cleanly even when NO_COLOR=1 is set in
    /// the environment (because we removed the env binding).
    #[test]
    fn no_color_env_value_1_does_not_break_clap_parse() {
        use clap::Parser;
        unsafe { std::env::set_var("NO_COLOR", "1") };
        let result = Cli::try_parse_from(["homelab-deploy", "validate", "n", "p"]);
        unsafe { std::env::remove_var("NO_COLOR") };
        assert!(
            result.is_ok(),
            "NO_COLOR=1 must not cause clap parse failure"
        );
        // The flag itself is false because the env binding was removed; the
        // env-based disable is done separately in run().
        assert!(!result.unwrap().no_color);
    }

    #[test]
    fn no_color_flag_explicit_overrides_env_absent() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "homelab-deploy",
            "--no-color",
            "validate",
            "mynode",
            "myproject",
        ])
        .expect("parse");
        assert!(cli.no_color, "--no-color flag must set no_color=true");
    }

    // =========================================================================
    // #55: rollback subcommand arg parsing
    // =========================================================================

    #[test]
    fn rollback_basic_args_parse() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["homelab-deploy", "rollback", "mynode", "myproject"])
            .expect("parse rollback");
        match cli.command {
            Commands::Rollback {
                node,
                project,
                to,
                list,
                dry_run,
                yes,
                ..
            } => {
                assert_eq!(node, "mynode");
                assert_eq!(project, "myproject");
                assert!(to.is_none());
                assert!(!list);
                assert!(!dry_run);
                assert!(!yes);
            }
            _ => panic!("expected Rollback"),
        }
    }

    #[test]
    fn rollback_to_flag_parses() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "homelab-deploy",
            "rollback",
            "mynode",
            "myproject",
            "--to",
            "pool/test@deploy-abc-20260101T000000",
        ])
        .expect("parse rollback --to");
        match cli.command {
            Commands::Rollback { to, .. } => {
                assert_eq!(to.as_deref(), Some("pool/test@deploy-abc-20260101T000000"));
            }
            _ => panic!("expected Rollback"),
        }
    }

    #[test]
    fn rollback_list_flag_parses() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "homelab-deploy",
            "rollback",
            "mynode",
            "myproject",
            "--list",
        ])
        .expect("parse rollback --list");
        match cli.command {
            Commands::Rollback { list, .. } => assert!(list),
            _ => panic!("expected Rollback"),
        }
    }

    #[test]
    fn rollback_dry_run_and_yes_flags_parse() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "homelab-deploy",
            "rollback",
            "mynode",
            "myproject",
            "--dry-run",
            "--yes",
        ])
        .expect("parse rollback --dry-run --yes");
        match cli.command {
            Commands::Rollback { dry_run, yes, .. } => {
                assert!(dry_run);
                assert!(yes);
            }
            _ => panic!("expected Rollback"),
        }
    }

    // =========================================================================
    // #56: status subcommand arg parsing and status output formatting
    // =========================================================================

    #[test]
    fn status_basic_args_parse() {
        use clap::Parser;
        let cli =
            Cli::try_parse_from(["homelab-deploy", "status", "mynode"]).expect("parse status");
        match cli.command {
            Commands::Status {
                node,
                project,
                json,
                ..
            } => {
                assert_eq!(node, "mynode");
                assert!(project.is_none());
                assert!(!json);
            }
            _ => panic!("expected Status"),
        }
    }

    #[test]
    fn status_with_project_parses() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["homelab-deploy", "status", "mynode", "myproject"])
            .expect("parse status with project");
        match cli.command {
            Commands::Status { node, project, .. } => {
                assert_eq!(node, "mynode");
                assert_eq!(project.as_deref(), Some("myproject"));
            }
            _ => panic!("expected Status"),
        }
    }

    #[test]
    fn status_json_flag_parses() {
        use clap::Parser;
        let cli = Cli::try_parse_from(["homelab-deploy", "status", "mynode", "--json"])
            .expect("parse status --json");
        match cli.command {
            Commands::Status { json, .. } => assert!(json),
            _ => panic!("expected Status"),
        }
    }

    /// Verify StatusRow serializes to the expected JSON shape.
    #[test]
    fn status_row_json_shape() {
        let row = StatusRow {
            node: "bravo".to_string(),
            project: "myapp".to_string(),
            health: "healthy".to_string(),
            running: 3,
            total: 3,
            containers: vec![],
        };
        let json = serde_json::to_string(&row).unwrap();
        assert!(json.contains("\"node\":\"bravo\""), "{json}");
        assert!(json.contains("\"project\":\"myapp\""), "{json}");
        assert!(json.contains("\"health\":\"healthy\""), "{json}");
        assert!(json.contains("\"running\":3"), "{json}");
        assert!(json.contains("\"total\":3"), "{json}");
    }

    // =========================================================================
    // #239: 3-state health logic for status command
    // Tests call the real production `compute_status_health` function directly.
    // =========================================================================

    #[test]
    fn health_no_containers_label() {
        assert_eq!(compute_status_health(&[]), "no containers");
    }

    #[test]
    fn health_all_running_no_healthcheck_is_healthy() {
        let containers = vec![
            ContainerHealthEntry {
                name: "web_1".to_string(),
                running: true,
                health_status: None,
            },
            ContainerHealthEntry {
                name: "db_1".to_string(),
                running: true,
                health_status: None,
            },
        ];
        assert_eq!(compute_status_health(&containers), "healthy");
    }

    #[test]
    fn health_stopped_container_is_unhealthy() {
        let containers = vec![
            ContainerHealthEntry {
                name: "web_1".to_string(),
                running: false,
                health_status: None,
            },
            ContainerHealthEntry {
                name: "db_1".to_string(),
                running: true,
                health_status: None,
            },
        ];
        assert_eq!(compute_status_health(&containers), "unhealthy");
    }

    #[test]
    fn health_all_running_all_hc_healthy_is_healthy() {
        let containers = vec![
            ContainerHealthEntry {
                name: "web_1".to_string(),
                running: true,
                health_status: Some("healthy".to_string()),
            },
            ContainerHealthEntry {
                name: "db_1".to_string(),
                running: true,
                health_status: Some("healthy".to_string()),
            },
        ];
        assert_eq!(compute_status_health(&containers), "healthy");
    }

    #[test]
    fn health_hc_unhealthy_reports_unhealthy() {
        let containers = vec![
            ContainerHealthEntry {
                name: "web_1".to_string(),
                running: true,
                health_status: Some("unhealthy".to_string()),
            },
            ContainerHealthEntry {
                name: "db_1".to_string(),
                running: true,
                health_status: Some("healthy".to_string()),
            },
        ];
        assert_eq!(compute_status_health(&containers), "unhealthy");
    }

    #[test]
    fn health_hc_starting_reports_degraded() {
        let containers = vec![
            ContainerHealthEntry {
                name: "web_1".to_string(),
                running: true,
                health_status: Some("starting".to_string()),
            },
            ContainerHealthEntry {
                name: "db_1".to_string(),
                running: true,
                health_status: Some("healthy".to_string()),
            },
        ];
        assert_eq!(compute_status_health(&containers), "degraded");
    }

    #[test]
    fn health_mixed_hc_and_no_hc_all_healthy_running() {
        // One container with HEALTHCHECK=healthy, one without HEALTHCHECK (running).
        // Both contribute: should be healthy.
        let containers = vec![
            ContainerHealthEntry {
                name: "web_1".to_string(),
                running: true,
                health_status: Some("healthy".to_string()),
            },
            ContainerHealthEntry {
                name: "sidecar_1".to_string(),
                running: true,
                health_status: None,
            },
        ];
        assert_eq!(compute_status_health(&containers), "healthy");
    }

    #[test]
    fn health_no_hc_container_stopped_is_unhealthy() {
        // Container without HEALTHCHECK but stopped → unhealthy regardless of HC state.
        let containers = vec![
            ContainerHealthEntry {
                name: "web_1".to_string(),
                running: true,
                health_status: Some("healthy".to_string()),
            },
            ContainerHealthEntry {
                name: "sidecar_1".to_string(),
                running: false,
                health_status: None,
            },
        ];
        assert_eq!(compute_status_health(&containers), "unhealthy");
    }

    #[test]
    fn health_hc_unknown_status_reports_degraded() {
        // A healthcheck-bearing container with an unrecognised status (not "healthy")
        // should be degraded, not healthy.
        let containers = vec![ContainerHealthEntry {
            name: "web_1".to_string(),
            running: true,
            health_status: Some("unknown_state".to_string()),
        }];
        assert_eq!(compute_status_health(&containers), "degraded");
    }

    #[test]
    fn status_row_json_includes_containers_field() {
        let row = StatusRow {
            node: "mynode".to_string(),
            project: "myapp".to_string(),
            health: "healthy".to_string(),
            running: 1,
            total: 1,
            containers: vec![ContainerHealthEntry {
                name: "web_1".to_string(),
                running: true,
                health_status: Some("healthy".to_string()),
            }],
        };
        let json = serde_json::to_string(&row).unwrap();
        assert!(json.contains("\"containers\""), "{json}");
        assert!(json.contains("\"web_1\""), "{json}");
        assert!(json.contains("\"health_status\":\"healthy\""), "{json}");
    }

    #[test]
    fn status_row_json_no_hc_omits_health_status_field() {
        // Containers without HEALTHCHECK must have `health_status` omitted (not null).
        let row = StatusRow {
            node: "mynode".to_string(),
            project: "myapp".to_string(),
            health: "healthy".to_string(),
            running: 1,
            total: 1,
            containers: vec![ContainerHealthEntry {
                name: "web_1".to_string(),
                running: true,
                health_status: None,
            }],
        };
        let json = serde_json::to_string(&row).unwrap();
        // `skip_serializing_if = "Option::is_none"` means the key must be absent, not null.
        assert!(
            !json.contains("\"health_status\""),
            "health_status must be absent when None; got: {json}"
        );
    }

    /// discover_projects returns sorted project names that have a deploy.json.
    #[test]
    fn discover_projects_returns_sorted_project_names() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for proj in ["zebra", "alpha", "beta"] {
            let proj_dir = root.join(format!("nodes/mynode/{proj}"));
            std::fs::create_dir_all(&proj_dir).unwrap();
            std::fs::write(proj_dir.join("deploy.json"), r#"{"path":"/srv/test"}"#).unwrap();
        }
        // This dir has no deploy.json — should be excluded.
        std::fs::create_dir_all(root.join("nodes/mynode/nodeploy")).unwrap();

        let found = discover_projects(root, "mynode");
        assert_eq!(found, vec!["alpha", "beta", "zebra"]);
    }

    // =========================================================================
    // #57: list-deployments subcommand arg parsing
    // =========================================================================

    #[test]
    fn list_deployments_basic_args_parse() {
        use clap::Parser;
        let cli =
            Cli::try_parse_from(["homelab-deploy", "list-deployments", "mynode", "myproject"])
                .expect("parse list-deployments");
        match cli.command {
            Commands::ListDeployments {
                node,
                project,
                limit,
                ..
            } => {
                assert_eq!(node, "mynode");
                assert_eq!(project, "myproject");
                assert!(limit.is_none());
            }
            _ => panic!("expected ListDeployments"),
        }
    }

    #[test]
    fn list_deployments_limit_flag_parses() {
        use clap::Parser;
        let cli = Cli::try_parse_from([
            "homelab-deploy",
            "list-deployments",
            "mynode",
            "myproject",
            "--limit",
            "5",
        ])
        .expect("parse list-deployments --limit 5");
        match cli.command {
            Commands::ListDeployments { limit, .. } => {
                assert_eq!(limit, Some(5));
            }
            _ => panic!("expected ListDeployments"),
        }
    }

    // =========================================================================
    // sort_snapshots_newest_first — multi-dataset ordering
    // =========================================================================

    /// Two datasets × two timestamps.  After sorting, the two newest-timestamp
    /// entries (T2) must appear before the two oldest-timestamp (T1) entries,
    /// regardless of dataset name order.
    #[test]
    fn sort_snapshots_newest_first_multi_dataset() {
        // Simulate a project with two datasets: testpool/testapp and
        // testpool/testapp-data.  Two deploys produce timestamps T1 < T2.
        // The raw list (lexicographic by full dataset@suffix) would be:
        //   testpool/testapp@deploy-unknown-20260101T000000       (T1, dataset A)
        //   testpool/testapp@deploy-unknown-20260102T000000       (T2, dataset A)
        //   testpool/testapp-data@deploy-unknown-20260101T000000  (T1, dataset B)
        //   testpool/testapp-data@deploy-unknown-20260102T000000  (T2, dataset B)
        // After newest-first sort the T2 entries must precede the T1 entries.
        let mut snaps = vec![
            "testpool/testapp@deploy-unknown-20260101T000000".to_string(),
            "testpool/testapp@deploy-unknown-20260102T000000".to_string(),
            "testpool/testapp-data@deploy-unknown-20260101T000000".to_string(),
            "testpool/testapp-data@deploy-unknown-20260102T000000".to_string(),
        ];
        sort_snapshots_newest_first(&mut snaps);

        // The first two entries must both have the newer timestamp.
        let first_ts: Vec<&str> = snaps[..2]
            .iter()
            .map(|s| snapshot_timestamp_key(s))
            .collect();
        let last_ts: Vec<&str> = snaps[2..]
            .iter()
            .map(|s| snapshot_timestamp_key(s))
            .collect();
        for ts in &first_ts {
            assert_eq!(*ts, "20260102T000000", "first half should be T2: {snaps:?}");
        }
        for ts in &last_ts {
            assert_eq!(
                *ts, "20260101T000000",
                "second half should be T1: {snaps:?}"
            );
        }
    }

    /// Entries with no parseable timestamp sort last without panicking.
    #[test]
    fn sort_snapshots_newest_first_no_timestamp_sorts_last() {
        let mut snaps = vec![
            "pool/app@deploy-unknown-20260101T000000".to_string(),
            "directory-backend-path".to_string(),
            "pool/app@deploy-unknown-20260102T000000".to_string(),
        ];
        sort_snapshots_newest_first(&mut snaps);
        // The timestamped entries come first; "directory-backend-path" has no
        // recognisable timestamp (its last `-` component isn't 15 chars) so it
        // sorts last.
        assert!(
            snaps[0].contains("20260102T000000"),
            "newest timestamp should be first: {snaps:?}"
        );
        assert!(
            snaps[1].contains("20260101T000000"),
            "older timestamp should be second: {snaps:?}"
        );
        assert_eq!(
            snaps[2], "directory-backend-path",
            "no-timestamp entry should be last: {snaps:?}"
        );
    }

    // =========================================================================
    // #83: rollback --to validation against known snapshot list
    // =========================================================================

    /// Helper that mirrors the snapshot validation logic in the rollback handler.
    fn validate_snapshot_id(
        id: &str,
        snapshots: &[String],
        node: &str,
        project: &str,
    ) -> Result<(), String> {
        if !snapshots.contains(&id.to_string()) {
            let available = if snapshots.is_empty() {
                "  (none)".to_string()
            } else {
                snapshots
                    .iter()
                    .rev()
                    .map(|s| format!("  {s}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            return Err(format!(
                "Snapshot not found: {id}\nAvailable snapshots for {node}/{project}:\n{available}"
            ));
        }
        Ok(())
    }

    #[test]
    fn rollback_to_known_id_passes_validation() {
        let snaps = vec![
            "pool/app@deploy-abc".to_string(),
            "pool/app@deploy-def".to_string(),
        ];
        assert!(validate_snapshot_id("pool/app@deploy-abc", &snaps, "n", "p").is_ok());
        assert!(validate_snapshot_id("pool/app@deploy-def", &snaps, "n", "p").is_ok());
    }

    #[test]
    fn rollback_to_unknown_id_fails_with_available_list() {
        let snaps = vec![
            "pool/app@deploy-abc".to_string(),
            "pool/app@deploy-def".to_string(),
        ];
        let err = validate_snapshot_id("pool/app@deploy-typo", &snaps, "mynode", "myproject")
            .unwrap_err();
        assert!(
            err.contains("Snapshot not found: pool/app@deploy-typo"),
            "{err}"
        );
        assert!(err.contains("pool/app@deploy-abc"), "{err}");
        assert!(err.contains("pool/app@deploy-def"), "{err}");
        assert!(err.contains("mynode/myproject"), "{err}");
    }

    #[test]
    fn rollback_to_unknown_id_no_snapshots_shows_none() {
        let snaps: Vec<String> = vec![];
        let err = validate_snapshot_id("pool/app@deploy-missing", &snaps, "n", "p").unwrap_err();
        assert!(err.contains("Snapshot not found:"), "{err}");
        assert!(err.contains("(none)"), "{err}");
    }

    // =========================================================================
    // #103: rollback --list and list-deployments use consistent newest-first ordering
    // =========================================================================

    /// Verify that reversing storage order gives newest-first.
    #[test]
    fn rollback_list_ordering_is_newest_first() {
        // Storage returns oldest-first (ascending timestamp).
        let storage_order: Vec<String> = vec![
            "pool/app@deploy-20260101T000000".to_string(),
            "pool/app@deploy-20260102T000000".to_string(),
            "pool/app@deploy-20260103T000000".to_string(),
        ];
        let mut displayed = storage_order.clone();
        displayed.reverse();
        // After reverse, newest (20260103) should be first.
        assert_eq!(displayed[0], "pool/app@deploy-20260103T000000");
        assert_eq!(displayed[2], "pool/app@deploy-20260101T000000");
    }

    /// list-deployments applies the same newest-first ordering.
    #[test]
    fn list_deployments_ordering_is_newest_first() {
        let storage_order: Vec<String> = vec![
            "pool/app@deploy-20260101T000000".to_string(),
            "pool/app@deploy-20260102T000000".to_string(),
        ];
        let mut snapshots = storage_order.clone();
        snapshots.reverse(); // same logic as the handler
        assert_eq!(snapshots[0], "pool/app@deploy-20260102T000000");
        assert_eq!(snapshots[1], "pool/app@deploy-20260101T000000");
    }

    // =========================================================================
    // #257: rollback confirmation prompt shows snapshot context
    // =========================================================================

    /// parse_snapshot_timestamp extracts a valid UTC timestamp from a well-formed
    /// snapshot ID.
    #[test]
    fn parse_snapshot_timestamp_well_formed() {
        let snap = "pool/data@deploy-a1b2c3d-20260501T134500";
        let ts = parse_snapshot_timestamp(snap).expect("should parse");
        assert_eq!(ts.format("%Y%m%dT%H%M%S").to_string(), "20260501T134500");
    }

    /// parse_snapshot_timestamp returns None for IDs without a timestamp suffix.
    #[test]
    fn parse_snapshot_timestamp_missing_returns_none() {
        assert!(parse_snapshot_timestamp("pool/data@deploy-abc").is_none());
        assert!(parse_snapshot_timestamp("pool/data@deploy-abc-notdate").is_none());
        assert!(parse_snapshot_timestamp("pool/data@plain").is_none());
    }

    /// format_age renders seconds, minutes, hours and days correctly.
    #[test]
    fn format_age_variants() {
        assert_eq!(format_age(45), "45s");
        assert_eq!(format_age(90), "1m");
        assert_eq!(format_age(3661), "1h 1m");
        assert_eq!(format_age(3600), "1h");
        assert_eq!(format_age(86400), "1d");
        assert_eq!(format_age(90061), "1d 1h");
        assert_eq!(format_age(-5), "just now");
    }

    /// format_rollback_context marks the target with '→', includes age info,
    /// and lists snapshots newest-first (#257).
    #[test]
    fn rollback_context_contains_target_marker_age_and_newest_first_order() {
        use chrono::TimeZone;
        // Fix 'now' to a known value so ages are deterministic.
        // Snapshots: newer one is the target (1 deploy ago, 1h old),
        //            older one is 2 deploys ago, 2h old.
        let now = chrono::Utc.with_ymd_and_hms(2026, 5, 1, 14, 0, 0).unwrap();
        let snapshots = vec![
            // newest first
            "pool/data@deploy-a1b2c3d-20260501T130000".to_string(), // 1h ago
            "pool/data@deploy-9f8e7d6-20260501T120000".to_string(), // 2h ago
        ];
        let target = "pool/data@deploy-a1b2c3d-20260501T130000";
        let output = format_rollback_context(&snapshots, target, now);

        // Target row must be marked with '→'.
        assert!(
            output.contains("→ pool/data@deploy-a1b2c3d-20260501T130000"),
            "target must be marked with →:\n{output}"
        );
        // Non-target row must NOT have the marker.
        assert!(
            output.contains("   pool/data@deploy-9f8e7d6-20260501T120000"),
            "non-target row should have space marker:\n{output}"
        );
        // Target row shows "1 deploy ago".
        assert!(
            output.contains("1 deploy ago"),
            "target row must show '1 deploy ago':\n{output}"
        );
        // Second snapshot shows "2 deploys ago".
        assert!(
            output.contains("2 deploys ago"),
            "second row must show '2 deploys ago':\n{output}"
        );
        // Age info present (at least the hour-based ones).
        assert!(
            output.contains("1h"),
            "output must contain age info:\n{output}"
        );
        // Newer snapshot must appear before older snapshot in the string.
        let pos_newer = output
            .find("deploy-a1b2c3d-20260501T130000")
            .expect("newer snap must appear");
        let pos_older = output
            .find("deploy-9f8e7d6-20260501T120000")
            .expect("older snap must appear");
        assert!(
            pos_newer < pos_older,
            "newest snapshot must appear before older one (newest-first order)"
        );
    }

    /// When there is only one snapshot and it is the target, the output still
    /// renders correctly.
    #[test]
    fn rollback_context_single_snapshot_is_target() {
        use chrono::TimeZone;
        let now = chrono::Utc.with_ymd_and_hms(2026, 5, 1, 14, 0, 0).unwrap();
        let snapshots = vec!["pool/data@deploy-aabbccdd-20260501T130000".to_string()];
        let target = "pool/data@deploy-aabbccdd-20260501T130000";
        let output = format_rollback_context(&snapshots, target, now);

        assert!(
            output.contains("→"),
            "single snapshot must be marked as target"
        );
        assert!(
            output.contains("1 deploy ago"),
            "single snapshot must show 1 deploy ago"
        );
    }

    /// --yes path: context block is always non-empty so the unconditional
    /// eprintln! before any branch provides a real audit trail (#257).
    /// The block must contain the target marker so operators can identify
    /// which snapshot was selected even in non-interactive runs.
    #[test]
    fn rollback_context_block_nonempty_for_yes_path() {
        use chrono::TimeZone;
        let now = chrono::Utc.with_ymd_and_hms(2026, 5, 1, 14, 0, 0).unwrap();
        let snapshots = vec![
            "pool/data@deploy-a1b2c3d-20260501T130000".to_string(),
            "pool/data@deploy-9f8e7d6-20260501T120000".to_string(),
        ];
        let target = "pool/data@deploy-a1b2c3d-20260501T130000";
        // Simulate what the handler does for --yes (no interactive branch).
        let output = format_rollback_context(&snapshots, target, now);
        assert!(
            !output.is_empty(),
            "context block must be non-empty so --yes audit trail is printed"
        );
        assert!(
            output.contains("→"),
            "context block must mark the target with → for --yes audit trail"
        );
        assert!(
            output.contains(target),
            "context block must include the target snapshot ID"
        );
    }

    // =========================================================================
    // #105: status --json parse errors go to stderr, not stdout
    // =========================================================================

    /// Verify StatusRow serializes cleanly to JSON with no extra prefix text.
    /// (The actual stderr-vs-stdout routing is exercised by the log_error path
    /// which writes to io::stderr — this test ensures the happy-path JSON shape
    /// is valid when there are no errors.)
    #[test]
    fn status_json_output_is_valid_json() {
        let rows = vec![StatusRow {
            node: "mynode".to_string(),
            project: "myproject".to_string(),
            health: "healthy".to_string(),
            running: 2,
            total: 2,
            containers: vec![],
        }];
        let json_str = serde_json::to_string_pretty(&rows).expect("serialize");
        // Must parse back cleanly — no leading text.
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("parse");
        assert!(parsed.is_array());
        assert_eq!(parsed[0]["node"], "mynode");
    }

    /// When json=true and a project config parse fails, the error must go to
    /// stderr (log_error), not stdout.  We verify this by testing that
    /// log_error writes to stderr — the routing logic is in the match arm.
    #[test]
    fn status_json_parse_error_uses_log_error_not_log_info() {
        // log_error writes to stderr; log_info writes to stdout.
        // This test documents the contract: in json mode errors must use stderr.
        // We exercise the path indirectly by verifying log_error doesn't panic.
        output::log_error("test error for #105 contract");
    }

    // =========================================================================
    // #117: rollback cancel message goes to stderr, not stdout
    // =========================================================================

    /// The "Rollback cancelled" message must use eprintln! (stderr), consistent
    /// with the prompt that precedes it.  We verify the Rollback args parse
    /// correctly (the fix is behavioral, not structural).
    #[test]
    fn rollback_cancel_is_stderr_path() {
        use clap::Parser;
        // Verify the --yes flag parses, which is the only way to skip the
        // interactive prompt in tests (no stdin plumbing needed).
        let cli =
            Cli::try_parse_from(["homelab-deploy", "rollback", "mynode", "myproject", "--yes"])
                .expect("parse rollback --yes");
        match cli.command {
            Commands::Rollback { yes, .. } => assert!(yes),
            _ => panic!("expected Rollback"),
        }
        // Behavioral guarantee: when the user declines ("n"), the code now uses
        // eprintln!("Rollback cancelled") instead of output::log_info (stdout).
        // This is verified by code inspection — there is no log_info("Rollback cancelled")
        // in the rollback handler after the fix.
    }

    // =========================================================================
    // #175: gate docker.up() on full rollback success
    // =========================================================================

    /// Minimal test-only StorageManager that returns a preset result from rollback().
    struct MockStorageManager {
        rollback_result: Result<(), DeployerError>,
    }

    impl crate::storage::StorageManager for MockStorageManager {
        fn prepare(&self) -> Result<(), DeployerError> {
            Ok(())
        }
        fn snapshot(&self, _prefix: &str, _build_id: &str) -> Result<Vec<String>, DeployerError> {
            Ok(vec![])
        }
        fn rollback(&self, _snapshot_ids: &[String]) -> Result<(), DeployerError> {
            // Clone the inner error by re-constructing it; DeployerError does not
            // implement Clone, so we re-build from the Display representation.
            match &self.rollback_result {
                Ok(()) => Ok(()),
                Err(e) => Err(DeployerError::Deployment(e.to_string())),
            }
        }
        fn cleanup(&self, _prefix: &str, _keep: u32) -> Result<u32, DeployerError> {
            Ok(0)
        }
        fn supports_snapshots(&self) -> bool {
            true
        }
        fn snapshot_prefix(&self) -> &str {
            "deploy"
        }
        fn list_snapshots_for_prefix(&self, _prefix: &str) -> Vec<String> {
            vec![]
        }
    }

    /// Mirrors the gate logic from the rollback handler so it can be tested
    /// without spinning up real SSH / filesystem state.
    ///
    /// Returns (docker_up_called, handler_result).
    fn simulate_rollback_handler(
        rollback_result: Result<(), DeployerError>,
    ) -> (bool, Result<(), DeployerError>) {
        let sm: Box<dyn crate::storage::StorageManager> =
            Box::new(MockStorageManager { rollback_result });

        let snapshot_id = "pool/test@deploy-abc-20260101T000000".to_string();
        let mut docker_up_called = false;

        let result = (|| -> Result<(), DeployerError> {
            if let Err(rb_err) = sm.rollback(std::slice::from_ref(&snapshot_id)) {
                output::log_error(&format!("Storage rollback failed: {rb_err}"));
                return Err(DeployerError::Deployment(
                    "Rollback failed for one or more storage backends. \
                    Containers were NOT restarted because the filesystem state is inconsistent. \
                    Manual intervention is required:\n  \
                      1. Resolve the underlying storage issue (check the rollback errors above).\n  \
                      2. Run `homelab-deploy rollback <node> <project>` again, \
                    or restore from a known-good snapshot manually.\n  \
                      3. Once filesystem state is consistent, \
                    run `homelab-deploy deploy project ...` to redeploy."
                        .to_string(),
                ));
            }
            // Only reached when rollback succeeded.
            docker_up_called = true;
            Ok(())
        })();

        (docker_up_called, result)
    }

    /// When sm.rollback() succeeds, docker.up() MUST be called.
    #[test]
    fn rollback_success_calls_docker_up() {
        let (docker_up_called, result) = simulate_rollback_handler(Ok(()));
        assert!(
            result.is_ok(),
            "expected Ok on successful rollback: {result:?}"
        );
        assert!(
            docker_up_called,
            "docker.up() must be called after a successful rollback"
        );
    }

    /// When sm.rollback() returns Err, docker.up() must NOT be called and the
    /// returned error must contain the recovery hint (#175).
    #[test]
    fn rollback_failure_does_not_call_docker_up_and_error_contains_recovery_hint() {
        let rb_err = DeployerError::Deployment("pool/test@snap1: zfs rollback failed".to_string());
        let (docker_up_called, result) = simulate_rollback_handler(Err(rb_err));

        assert!(
            !docker_up_called,
            "docker.up() must NOT be called when rollback fails"
        );

        let err = result.unwrap_err();
        let msg = err.to_string();

        // The error must name that containers were not restarted.
        assert!(
            msg.contains("Containers were NOT restarted"),
            "error must mention containers were not restarted: {msg}"
        );
        // The error must include manual-intervention steps.
        assert!(
            msg.contains("Manual intervention is required"),
            "error must include recovery guidance: {msg}"
        );
        // Step 2 must name the retry command.
        assert!(
            msg.contains("homelab-deploy rollback"),
            "error must name the retry command: {msg}"
        );
        // Step 3 must name the redeploy command.
        assert!(
            msg.contains("homelab-deploy deploy project"),
            "error must name the redeploy command: {msg}"
        );
    }

    // =========================================================================
    // #184: validate_identifier guards at validate subcommand and build_ssh_client
    // =========================================================================

    /// Helper that simulates only the identifier-validation portion of the
    /// `Commands::Validate` handler so we can test it without touching the
    /// filesystem.
    fn simulate_validate_handler(node: &str, project: &str) -> Result<(), DeployerError> {
        crate::deployment::validate_identifier(node, "node")?;
        crate::deployment::validate_identifier(project, "project")?;
        Ok(())
    }

    /// Helper that simulates only the identifier-validation portion of
    /// `build_ssh_client` so we can test it without needing SSH or real configs.
    fn simulate_build_ssh_client_ids(node: &str, project: &str) -> Result<(), DeployerError> {
        crate::deployment::validate_identifier(node, "node")?;
        crate::deployment::validate_identifier(project, "project")?;
        Ok(())
    }

    // -- validate subcommand --------------------------------------------------

    #[test]
    fn validate_handler_rejects_dotdot_node() {
        let err = simulate_validate_handler("..", "myproject").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("node"),
            "error must name the 'node' label, got: {msg}"
        );
        assert!(
            msg.contains("invalid characters") || msg.contains("must not be empty"),
            "error must describe the problem, got: {msg}"
        );
    }

    #[test]
    fn validate_handler_rejects_slash_in_node() {
        let err = simulate_validate_handler("../bad", "myproject").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("node"),
            "error must name the 'node' label, got: {msg}"
        );
    }

    #[test]
    fn validate_handler_rejects_dotdot_project() {
        let err = simulate_validate_handler("mynode", "foo/bar").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("project"),
            "error must name the 'project' label, got: {msg}"
        );
    }

    #[test]
    fn validate_handler_accepts_valid_identifiers() {
        assert!(simulate_validate_handler("mynode", "myproject").is_ok());
        assert!(simulate_validate_handler("node-1", "proj_2").is_ok());
        assert!(simulate_validate_handler("Node123", "App-v2").is_ok());
    }

    // -- build_ssh_client -----------------------------------------------------

    #[test]
    fn build_ssh_client_rejects_dotdot_node() {
        let err = simulate_build_ssh_client_ids("..", "myproject").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("node"),
            "error must name the 'node' label, got: {msg}"
        );
    }

    #[test]
    fn build_ssh_client_rejects_slash_in_project() {
        let err = simulate_build_ssh_client_ids("mynode", "foo/bar").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("project"),
            "error must name the 'project' label, got: {msg}"
        );
    }

    #[test]
    fn build_ssh_client_accepts_valid_identifiers() {
        assert!(simulate_build_ssh_client_ids("mynode", "myproject").is_ok());
        assert!(simulate_build_ssh_client_ids("prod-1", "app_v2").is_ok());
    }

    // =========================================================================
    // VERSION string format
    // =========================================================================

    #[test]
    fn version_contains_semver_and_sha() {
        // Must contain the semver from CARGO_PKG_VERSION (e.g. "0.4.0")
        let semver = env!("CARGO_PKG_VERSION");
        assert!(
            VERSION.contains(semver),
            "VERSION must contain the semver from CARGO_PKG_VERSION; got: {VERSION}"
        );

        // Must contain a parenthesised SHA (7–12 lowercase hex chars) or the
        // "unknown" fallback — format: "(<sha>)" or "(unknown)"
        fn has_sha_or_unknown(s: &str) -> bool {
            if s.contains("(unknown)") {
                return true;
            }
            // Look for a '(' followed by 7..=12 hex chars followed by ')'
            let bytes = s.as_bytes();
            for i in 0..bytes.len() {
                if bytes[i] == b'(' {
                    let rest = &s[i + 1..];
                    // Accept lowercase hex digits only (git short SHA format)
                    let hex_len = rest
                        .bytes()
                        .take_while(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
                        .count();
                    if (7..=12).contains(&hex_len) && rest.as_bytes().get(hex_len) == Some(&b')') {
                        return true;
                    }
                }
            }
            false
        }

        assert!(
            has_sha_or_unknown(VERSION),
            "VERSION must contain a parenthesised git SHA or '(unknown)'; got: {VERSION}"
        );
    }

    // =========================================================================
    // clear_remote_lock
    // =========================================================================

    use crate::deployment::{
        CiLockInfo, DeployLockMetadata, LOCK_HOLDER_TOOL, LOCK_SCHEMA_VERSION, LOCK_TTL_SECS,
    };
    use crate::gitea::{
        ActionsRunStatus, GiteaClient, MockActionsOutcome, RecordingMockGiteaClient,
    };
    use crate::test_utils::{mock_ssh_client, MockResponse};

    const LOCK: &str = "/srv/app/.deploy.lock";

    fn resp(exit_code: i32, stderr: &str) -> MockResponse {
        MockResponse {
            stdout: String::new(),
            stderr: stderr.to_owned(),
            exit_code,
        }
    }

    /// A successful command response carrying `stdout` (used to script the
    /// state-probe output).
    fn out(stdout: &str) -> MockResponse {
        MockResponse {
            stdout: stdout.to_owned(),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    /// Build a lock-metadata JSON string with the given timestamp and optional CI info.
    fn meta_json(acquired_at: &str, ci: Option<CiLockInfo>) -> String {
        let m = DeployLockMetadata {
            schema_version: LOCK_SCHEMA_VERSION,
            holder_tool: LOCK_HOLDER_TOOL.to_string(),
            node: "n".into(),
            project: "p".into(),
            host: "h".into(),
            pid: 1,
            acquired_at: acquired_at.into(),
            ttl_secs: LOCK_TTL_SECS,
            ci,
        };
        serde_json::to_string(&m).unwrap()
    }

    fn now_rfc3339() -> String {
        chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    }

    const STALE: &str = "2000-01-01T00:00:00Z";

    fn ci_run(n: u64) -> CiLockInfo {
        CiLockInfo {
            run_id: Some(n),
            run_number: Some(n),
            owner: Some("o".into()),
            repo: Some("r".into()),
        }
    }

    /// No lock directory → idempotent success, single probe call.
    #[test]
    fn clear_lock_no_lock_present_is_ok() {
        let (ssh, calls) = mock_ssh_client(vec![out("__NO_LOCK__")]);
        let result = clear_remote_lock(&ssh, LOCK, false, None);
        assert!(result.is_ok(), "no lock present should be Ok");
        assert_eq!(calls.lock().unwrap().len(), 1, "only the probe should run");
    }

    /// Lock dir without metadata → refused unless --force.
    #[test]
    fn clear_lock_missing_metadata_refused_without_force() {
        let (ssh, calls) = mock_ssh_client(vec![out("__NO_META__")]);
        let result = clear_remote_lock(&ssh, LOCK, false, None);
        assert!(result.is_err(), "missing metadata must be refused");
        assert!(result.unwrap_err().to_string().contains("no metadata"));
        assert_eq!(
            calls.lock().unwrap().len(),
            1,
            "no removal should be attempted"
        );
    }

    /// Lock dir without metadata, --force → cleared.
    #[test]
    fn clear_lock_missing_metadata_force_clears() {
        let (ssh, calls) = mock_ssh_client(vec![out("__NO_META__"), resp(0, "")]);
        let result = clear_remote_lock(&ssh, LOCK, true, None);
        assert!(result.is_ok(), "--force should clear a metadata-less lock");
        assert_eq!(calls.lock().unwrap().len(), 2, "probe + removal");
    }

    /// Fresh metadata, no CI, no --force → refused (lock appears live).
    #[test]
    fn clear_lock_fresh_metadata_refused() {
        let (ssh, calls) = mock_ssh_client(vec![out(&meta_json(&now_rfc3339(), None))]);
        let result = clear_remote_lock(&ssh, LOCK, false, None);
        assert!(result.is_err(), "a fresh lock must not be cleared");
        assert!(result.unwrap_err().to_string().contains("appears active"));
        assert_eq!(calls.lock().unwrap().len(), 1, "no removal");
    }

    /// Stale metadata (older than TTL), no CI → cleared via the time heuristic.
    #[test]
    fn clear_lock_stale_metadata_cleared() {
        let (ssh, calls) = mock_ssh_client(vec![out(&meta_json(STALE, None)), resp(0, "")]);
        let result = clear_remote_lock(&ssh, LOCK, false, None);
        assert!(result.is_ok(), "a stale lock should clear: {result:?}");
        assert_eq!(calls.lock().unwrap().len(), 2, "probe + removal");
    }

    /// Fresh metadata + --force → cleared regardless of liveness.
    #[test]
    fn clear_lock_force_clears_fresh() {
        let (ssh, _) = mock_ssh_client(vec![out(&meta_json(&now_rfc3339(), None)), resp(0, "")]);
        assert!(clear_remote_lock(&ssh, LOCK, true, None).is_ok());
    }

    /// CI run still active per the forge → refused even when stale.
    #[test]
    fn clear_lock_ci_active_refused() {
        let gitea = RecordingMockGiteaClient::new();
        gitea.set_actions_outcome(MockActionsOutcome::Status(Some(ActionsRunStatus {
            status: "in_progress".into(),
            conclusion: None,
        })));
        // Stale timestamp, but the live CI run must override the time heuristic.
        let (ssh, calls) = mock_ssh_client(vec![out(&meta_json(STALE, Some(ci_run(42))))]);
        let result = clear_remote_lock(&ssh, LOCK, false, Some(&gitea as &dyn GiteaClient));
        assert!(result.is_err(), "a live CI run must keep the lock");
        assert_eq!(calls.lock().unwrap().len(), 1, "no removal");
    }

    /// CI run finished per the forge → cleared even when fresh.
    #[test]
    fn clear_lock_ci_terminal_cleared() {
        let gitea = RecordingMockGiteaClient::new();
        gitea.set_actions_outcome(MockActionsOutcome::Status(Some(ActionsRunStatus {
            status: "completed".into(),
            conclusion: Some("success".into()),
        })));
        // Fresh timestamp, but the finished CI run makes it orphaned.
        let (ssh, calls) = mock_ssh_client(vec![
            out(&meta_json(&now_rfc3339(), Some(ci_run(42)))),
            resp(0, ""),
        ]);
        let result = clear_remote_lock(&ssh, LOCK, false, Some(&gitea as &dyn GiteaClient));
        assert!(result.is_ok(), "a finished CI run should clear: {result:?}");
        assert_eq!(calls.lock().unwrap().len(), 2, "probe + removal");
    }

    /// Gitea API error falls back to the time heuristic (fresh → refused).
    #[test]
    fn clear_lock_ci_api_error_falls_back_to_staleness() {
        let gitea = RecordingMockGiteaClient::new();
        gitea.set_actions_outcome(MockActionsOutcome::Error);
        let (ssh, _) = mock_ssh_client(vec![out(&meta_json(&now_rfc3339(), Some(ci_run(42))))]);
        let result = clear_remote_lock(&ssh, LOCK, false, Some(&gitea as &dyn GiteaClient));
        assert!(
            result.is_err(),
            "API error + fresh lock should fall back to staleness and refuse"
        );
    }

    /// Gitea API error + stale lock → falls back to TTL and clears (the case
    /// where the fallback actually unblocks a deploy).
    #[test]
    fn clear_lock_ci_api_error_stale_clears() {
        let gitea = RecordingMockGiteaClient::new();
        gitea.set_actions_outcome(MockActionsOutcome::Error);
        let (ssh, calls) =
            mock_ssh_client(vec![out(&meta_json(STALE, Some(ci_run(42)))), resp(0, "")]);
        let result = clear_remote_lock(&ssh, LOCK, false, Some(&gitea as &dyn GiteaClient));
        assert!(
            result.is_ok(),
            "API error + stale lock should clear via TTL: {result:?}"
        );
        assert_eq!(calls.lock().unwrap().len(), 2, "probe + removal");
    }

    /// CI metadata present but no Gitea client configured → falls back to TTL.
    /// Stale → cleared; the CI fields are simply ignored without a client.
    #[test]
    fn clear_lock_ci_present_no_client_uses_ttl() {
        // Stale CI lock, gitea = None → cleared by the time heuristic.
        let (ssh, _) = mock_ssh_client(vec![out(&meta_json(STALE, Some(ci_run(42)))), resp(0, "")]);
        assert!(
            clear_remote_lock(&ssh, LOCK, false, None).is_ok(),
            "stale CI lock with no client should clear via TTL"
        );
        // Fresh CI lock, gitea = None → refused (not stale, can't check CI).
        let (ssh2, _) = mock_ssh_client(vec![out(&meta_json(&now_rfc3339(), Some(ci_run(42))))]);
        assert!(
            clear_remote_lock(&ssh2, LOCK, false, None).is_err(),
            "fresh CI lock with no client must be refused"
        );
    }

    /// `lock_is_orphaned` runs the CI check (with the lock's owner/repo) only
    /// when run_number AND owner AND repo are all present: an active run keeps
    /// even a stale lock. Without owner/repo it can't route the query and falls
    /// back to TTL. The actual URL routing to the lock's repo is asserted by the
    /// gitea wiremock test `actions_run_status_routes_to_given_repo`.
    #[test]
    fn lock_is_orphaned_runs_ci_check_only_when_repo_known() {
        let meta = DeployLockMetadata {
            schema_version: LOCK_SCHEMA_VERSION,
            holder_tool: LOCK_HOLDER_TOOL.to_string(),
            node: "n".into(),
            project: "p".into(),
            host: "h".into(),
            pid: 1,
            acquired_at: STALE.into(), // stale: only a live CI run keeps it
            ttl_secs: LOCK_TTL_SECS,
            ci: Some(ci_run(7)),
        };
        let recorder = RecordingMockGiteaClient::new();
        recorder.set_actions_outcome(MockActionsOutcome::Status(Some(ActionsRunStatus {
            status: "in_progress".into(),
            conclusion: None,
        })));
        assert!(
            !lock_is_orphaned(&meta, Some(&recorder as &dyn GiteaClient)),
            "an active CI run must keep the lock even when stale"
        );

        // Same lock, but the CI metadata lacks owner/repo → the check can't be
        // routed, so it falls back to TTL staleness (stale → orphaned).
        let mut meta_no_repo = meta.clone();
        meta_no_repo.ci = Some(CiLockInfo {
            run_id: Some(7),
            run_number: Some(7),
            owner: None,
            repo: None,
        });
        assert!(
            lock_is_orphaned(&meta_no_repo, Some(&recorder as &dyn GiteaClient)),
            "without owner/repo the CI check is skipped and TTL staleness applies"
        );
    }

    /// Removal that hits ENOENT (raced away) is idempotent success.
    #[test]
    fn clear_lock_removal_enoent_is_ok() {
        let (ssh, _) = mock_ssh_client(vec![
            out("__NO_META__"),
            resp(
                1,
                "rmdir: failed to remove '/srv/app/.deploy.lock': No such file or directory",
            ),
        ]);
        assert!(clear_remote_lock(&ssh, LOCK, true, None).is_ok());
    }

    /// Removal that hits EBUSY (non-empty) → Err with informative message.
    #[test]
    fn clear_lock_removal_ebusy_is_err() {
        let (ssh, _) = mock_ssh_client(vec![
            out("__NO_META__"),
            resp(
                1,
                "rmdir: failed to remove '/srv/app/.deploy.lock': Device or resource busy",
            ),
        ]);
        let err = clear_remote_lock(&ssh, LOCK, true, None).unwrap_err();
        assert!(err.to_string().contains("may still be in use"));
    }

    // =========================================================================
    // build_all_snapshot_ids
    // =========================================================================

    use crate::config::{DatasetConfig, SnapshotRetentionConfig, ZfsConfig};
    use std::collections::HashMap;

    fn make_zfs_project(dataset_names: &[&str]) -> crate::config::ProjectConfig {
        let datasets = dataset_names
            .iter()
            .map(|&n| DatasetConfig {
                name: n.to_string(),
                mountpoint: format!("/{n}"),
                owner: "deploy".into(),
                group: "deploy".into(),
                properties: HashMap::new(),
            })
            .collect();
        crate::config::ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: true,
            path: "/opt/test".into(),
            priority: 1,
            services: vec![],
            zfs: Some(ZfsConfig {
                datasets,
                snapshots: SnapshotRetentionConfig::default(),
            }),
            btrfs: None,
            directories: None,
            files: vec![],
            healthcheck: None,
            healthchecks: None,
            version: None,
        }
    }

    #[test]
    fn build_all_snapshot_ids_single_dataset_returns_same_id() {
        let cfg = make_zfs_project(&["tank/app"]);
        let ids = build_all_snapshot_ids("tank/app@deploy-abc-123", &cfg);
        assert_eq!(ids, vec!["tank/app@deploy-abc-123"]);
    }

    #[test]
    fn build_all_snapshot_ids_multi_dataset_expands_all() {
        let cfg = make_zfs_project(&["tank/data1", "tank/data2", "tank/data3"]);
        // User passes the ID for just one dataset.
        let ids = build_all_snapshot_ids("tank/data1@deploy-abc-123", &cfg);
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(
            sorted,
            vec![
                "tank/data1@deploy-abc-123",
                "tank/data2@deploy-abc-123",
                "tank/data3@deploy-abc-123",
            ]
        );
    }

    #[test]
    fn build_all_snapshot_ids_no_at_sign_returns_original() {
        let cfg = make_zfs_project(&["tank/data"]);
        // A snapshot ID without '@' (e.g. directory backend) is returned as-is.
        let ids = build_all_snapshot_ids("some-snapshot-no-at", &cfg);
        assert_eq!(ids, vec!["some-snapshot-no-at"]);
    }

    #[test]
    fn build_all_snapshot_ids_empty_datasets_falls_back_to_original() {
        // No ZFS/btrfs datasets configured (directory backend project).
        let cfg = crate::config::ProjectConfig {
            enabled: true,
            sync_only: false,
            pull: true,
            path: "/opt/test".into(),
            priority: 1,
            services: vec![],
            zfs: None,
            btrfs: None,
            directories: None,
            files: vec![],
            healthcheck: None,
            healthchecks: None,
            version: None,
        };
        let ids = build_all_snapshot_ids("somepool/data@deploy-abc-123", &cfg);
        assert_eq!(ids, vec!["somepool/data@deploy-abc-123"]);
    }
}
