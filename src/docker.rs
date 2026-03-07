use std::collections::HashMap;

use crate::error::DeployerError;
use crate::output;
use crate::ssh::SshClient;

#[derive(Debug, Clone)]
pub struct ContainerState {
    pub name: String,
    pub service: String,
    pub image: String,
    pub created_at: String,
    pub state: String,
}

#[derive(Debug, Clone)]
pub struct ImageState {
    pub container_name: String,
    pub image_id: String,
    pub repository: String,
    pub tag: String,
}

#[derive(Debug, Clone)]
pub struct ImageDigest {
    pub service: String,
    pub image_ref: String,
    pub digest: String,
}

#[derive(Debug, Clone)]
pub struct DeployResult {
    pub container_actions: HashMap<String, String>,
    pub images_pulled: Vec<String>,
}

pub struct DockerComposeClient<'a> {
    ssh: &'a SshClient,
    compose_dir: String,
}

impl<'a> DockerComposeClient<'a> {
    pub fn new(ssh: &'a SshClient, compose_dir: &str) -> Self {
        Self {
            ssh,
            compose_dir: compose_dir.to_string(),
        }
    }

    fn run(&self, cmd: &str, hide_output: bool) -> Result<String, DeployerError> {
        let compose_dir_quoted = shlex::try_quote(&self.compose_dir)
            .unwrap_or(std::borrow::Cow::Borrowed(&self.compose_dir));
        let full_cmd = format!("cd {compose_dir_quoted} && docker compose {cmd}");
        self.ssh.run_remote(&full_cmd, hide_output, true)
    }

    pub fn validate(&self) -> Result<(), DeployerError> {
        output::log_step("Validating compose configuration...");
        self.run("config", true)?;
        output::log_info("Validation passed");
        Ok(())
    }

    pub fn get_container_states(&self) -> HashMap<String, ContainerState> {
        let output = match self.run("ps --format json -a", true) {
            Ok(o) => o,
            Err(_) => return HashMap::new(),
        };

        let mut states = HashMap::new();
        for line in output.lines() {
            if line.is_empty() {
                continue;
            }
            if let Ok(data) = serde_json::from_str::<serde_json::Value>(line) {
                let name = data.get("Name").and_then(|v| v.as_str()).unwrap_or("");
                if !name.is_empty() {
                    states.insert(
                        name.to_string(),
                        ContainerState {
                            name: name.to_string(),
                            service: data
                                .get("Service")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            image: data
                                .get("Image")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            created_at: data
                                .get("CreatedAt")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            state: data
                                .get("State")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                        },
                    );
                }
            }
        }
        states
    }

    pub fn get_image_states(&self) -> HashMap<String, ImageState> {
        let output = match self.run("images --format json", true) {
            Ok(o) => o,
            Err(_) => return HashMap::new(),
        };

        let mut states = HashMap::new();
        if let Ok(data) = serde_json::from_str::<Vec<serde_json::Value>>(&output) {
            for item in data {
                let container_name = item
                    .get("ContainerName")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !container_name.is_empty() {
                    states.insert(
                        container_name.to_string(),
                        ImageState {
                            container_name: container_name.to_string(),
                            image_id: item
                                .get("ID")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            repository: item
                                .get("Repository")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            tag: item
                                .get("Tag")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                        },
                    );
                }
            }
        }
        states
    }

    pub fn pull(&self, services: &[String]) -> Result<(), DeployerError> {
        output::log_step("Pulling latest images...");
        let mut cmd = "pull --quiet".to_string();
        for s in services {
            let quoted = shlex::try_quote(s).unwrap_or(std::borrow::Cow::Borrowed(s));
            cmd.push(' ');
            cmd.push_str(&quoted);
        }
        self.run(&cmd, true)?;
        output::log_info("Images pulled");
        Ok(())
    }

    pub fn up(&self, services: &[String]) -> Result<(), DeployerError> {
        output::log_step("Deploying with docker compose...");
        let mut cmd = "up -d".to_string();
        for s in services {
            let quoted = shlex::try_quote(s).unwrap_or(std::borrow::Cow::Borrowed(s));
            cmd.push(' ');
            cmd.push_str(&quoted);
        }
        self.run(&cmd, true)?;
        output::log_info("Containers started");
        Ok(())
    }

    pub fn deploy(
        &self,
        services: &[String],
        pull: bool,
        dry_run: bool,
    ) -> Result<DeployResult, DeployerError> {
        let containers_before = self.get_container_states();
        let images_before = self.get_image_states();

        let mut images_pulled = Vec::new();
        if pull {
            if dry_run {
                let services_str = if services.is_empty() {
                    "all services".to_string()
                } else {
                    services.join(" ")
                };
                output::log_info(&format!("[DRY RUN] Would pull images for: {services_str}"));
            } else {
                self.pull(services)?;
                let images_after_pull = self.get_image_states();
                for (name, img_state) in &images_after_pull {
                    match images_before.get(name) {
                        None => images_pulled.push(name.clone()),
                        Some(before) => {
                            if before.image_id != img_state.image_id {
                                images_pulled.push(name.clone());
                            }
                        }
                    }
                }
            }
        }

        let containers_after = if dry_run {
            let services_str = if services.is_empty() {
                "all services".to_string()
            } else {
                services.join(" ")
            };
            output::log_info(&format!(
                "[DRY RUN] Would start containers for: {services_str}"
            ));
            containers_before.clone()
        } else {
            self.up(services)?;
            self.get_container_states()
        };

        let mut actions = HashMap::new();
        for (name, after) in &containers_after {
            match containers_before.get(name) {
                None => {
                    actions.insert(name.clone(), "Created".to_string());
                }
                Some(before) => {
                    if before.created_at != after.created_at {
                        actions.insert(name.clone(), "Recreated".to_string());
                    } else if before.state != "running" && after.state == "running" {
                        actions.insert(name.clone(), "Started".to_string());
                    } else {
                        actions.insert(name.clone(), "Unchanged".to_string());
                    }
                }
            }
        }

        Ok(DeployResult {
            container_actions: actions,
            images_pulled,
        })
    }

    pub fn ps(&self) -> Result<String, DeployerError> {
        self.run("ps", true)
    }

    pub fn get_image_digests(
        &self,
        services: &[String],
    ) -> Result<Vec<ImageDigest>, DeployerError> {
        let output = match self.run("ps -q", true) {
            Ok(o) => o,
            Err(_) => return Ok(Vec::new()),
        };

        let container_ids: Vec<&str> = output.lines().filter(|l| !l.trim().is_empty()).collect();
        if container_ids.is_empty() {
            return Ok(Vec::new());
        }

        let ids_arg: Vec<String> = container_ids
            .iter()
            .map(|id| {
                shlex::try_quote(id.trim())
                    .unwrap_or(std::borrow::Cow::Borrowed(id.trim()))
                    .into_owned()
            })
            .collect();
        let inspect_cmd = format!("docker inspect {}", ids_arg.join(" "));

        let inspect_output = match self.ssh.run_remote(&inspect_cmd, true, true) {
            Ok(o) => o,
            Err(_) => return Ok(Vec::new()),
        };

        let containers: Vec<serde_json::Value> = match serde_json::from_str(&inspect_output) {
            Ok(c) => c,
            Err(_) => return Ok(Vec::new()),
        };

        let mut result = Vec::new();
        for container in &containers {
            let service = container
                .pointer("/Config/Labels/com.docker.compose.service")
                .and_then(|v| v.as_str())
                .unwrap_or("");

            if !services.is_empty() && !services.iter().any(|s| s == service) {
                continue;
            }

            let image_ref = container
                .pointer("/Config/Image")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            let image_id = container
                .get("Image")
                .and_then(|v| v.as_str())
                .unwrap_or("");

            let mut digest = String::new();
            if !image_id.is_empty() {
                let id_quoted =
                    shlex::try_quote(image_id).unwrap_or(std::borrow::Cow::Borrowed(image_id));
                let img_cmd = format!(
                    "docker image inspect {id_quoted} --format '{{{{index .RepoDigests 0}}}}'"
                );
                if let Ok(img_output) = self.ssh.run_remote(&img_cmd, true, true) {
                    if img_output.contains("@sha256:") {
                        if let Some(d) = img_output.split('@').nth(1) {
                            digest = d.trim().to_string();
                        }
                    }
                }
            }

            result.push(ImageDigest {
                service: service.to_string(),
                image_ref,
                digest,
            });
        }

        Ok(result)
    }

    pub fn deploy_with_digests(
        &self,
        digests: &[ImageDigest],
        services: &[String],
    ) -> Result<(), DeployerError> {
        if digests.is_empty() {
            return Ok(());
        }

        output::log_step("Redeploying previous images...");

        let mut overrides: HashMap<&str, String> = HashMap::new();
        for d in digests {
            if !services.is_empty() && !services.iter().any(|s| s == &d.service) {
                continue;
            }
            if !d.digest.is_empty() {
                let repo = d.image_ref.split(':').next().unwrap_or(&d.image_ref);
                overrides.insert(&d.service, format!("{repo}@{}", d.digest));
            } else {
                overrides.insert(&d.service, d.image_ref.clone());
            }
        }

        if overrides.is_empty() {
            output::log_info("No image overrides to apply");
            return Ok(());
        }

        let mut yaml_lines = vec!["services:".to_string()];
        for (service, image) in &overrides {
            yaml_lines.push(format!("  {service}:"));
            yaml_lines.push(format!("    image: {image}"));
        }
        let override_yaml = yaml_lines.join("\n") + "\n";

        let override_path = format!("{}/docker-compose.rollback.yml", self.compose_dir);

        self.ssh
            .write_remote_file(&override_yaml, &override_path, 0o644)?;

        let result = self.run(
            "-f docker-compose.yml -f docker-compose.rollback.yml up -d",
            true,
        );

        // Clean up override file regardless
        let rm_path =
            shlex::try_quote(&override_path).unwrap_or(std::borrow::Cow::Borrowed(&override_path));
        let _ = self.ssh.run_remote(&format!("rm -f {rm_path}"), true, true);

        result?;
        output::log_info("Redeployed with previous images");
        Ok(())
    }
}

pub fn print_deployment_summary(result: &DeployResult) {
    let actions = &result.container_actions;
    let images_pulled = &result.images_pulled;

    if actions.is_empty() {
        println!("\n▶ Deployment summary: No containers found");
        return;
    }

    let mut recreated = Vec::new();
    let mut started = Vec::new();
    let mut created = Vec::new();
    let mut unchanged = Vec::new();

    for (container, action) in actions {
        match action.as_str() {
            "Recreated" => recreated.push(container.as_str()),
            "Started" => started.push(container.as_str()),
            "Created" => created.push(container.as_str()),
            "Unchanged" => unchanged.push(container.as_str()),
            _ => started.push(container.as_str()),
        }
    }

    println!();
    println!("{}", "=".repeat(50));
    println!("▶ Deployment Summary");
    println!("{}", "=".repeat(50));

    if !images_pulled.is_empty() {
        println!("\n  [v] Images pulled ({}):", images_pulled.len());
        let mut sorted = images_pulled.clone();
        sorted.sort();
        for c in &sorted {
            println!("      - {c}");
        }
    }

    if !recreated.is_empty() {
        recreated.sort();
        println!("\n  [~] Recreated ({}):", recreated.len());
        for c in &recreated {
            println!("      - {c}");
        }
    }

    if !created.is_empty() {
        created.sort();
        println!("\n  [+] Created ({}):", created.len());
        for c in &created {
            println!("      - {c}");
        }
    }

    if !started.is_empty() {
        started.sort();
        println!("\n  [>] Started ({}):", started.len());
        for c in &started {
            println!("      - {c}");
        }
    }

    if !unchanged.is_empty() {
        unchanged.sort();
        println!("\n  [=] Unchanged ({}):", unchanged.len());
        for c in &unchanged {
            println!("      - {c}");
        }
    }

    let total = actions.len();
    let changed = recreated.len() + created.len() + started.len();
    println!(
        "\n  Total: {total} containers, {changed} changed, {} unchanged",
        unchanged.len()
    );
    if !images_pulled.is_empty() {
        println!("  Images: {} pulled", images_pulled.len());
    }
    println!("{}", "=".repeat(50));
}
