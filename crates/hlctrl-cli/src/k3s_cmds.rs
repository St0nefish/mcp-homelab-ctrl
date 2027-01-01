//! `hlctrl k3s ...`: the CLI twins of the `homelab_k3s_*` tools, over the
//! same [`hlctrl_core::kube::write`]. The CLI is the admin, so it is asked
//! nothing: `k3s diff` is how to look before an apply, and `k3s remove
//! --preflight` before a removal.

use clap::{Subcommand, ValueEnum};
use hlctrl_core::error::{HlError, Result};
use hlctrl_core::git::GitRepo;
use hlctrl_core::kube::Scope;
use hlctrl_core::kube::scaffold::{self, AppSpec, Storage};
use hlctrl_core::kube::write::{
    self, Change, Cluster, ObjectRef, Recorder, ScaleAction, WorkloadKind,
};
use serde_json::{Value, json};

use hlctrl_core::discovery::{resolve_target, which};
use hlctrl_core::files::secrets::{
    EnvKey, SecretAlphabet, SecretTarget, check_copy_shape, check_delete_target, secret_bytes,
};
use hlctrl_core::kube::secrets::{self, AppSecretSet, AppSecrets};
use hlctrl_core::resolver::OpRef;
use hlctrl_core::resolver::transform::SecretTransform;
use hlctrl_core::standards::{StandardsConfig, manifests};

use crate::node_cmds::{ChangelogFlags, Env, SecretAlphabetArg, SecretTransformArg};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum KindArg {
    Deployment,
    Statefulset,
    Daemonset,
}

impl From<KindArg> for WorkloadKind {
    fn from(k: KindArg) -> Self {
        match k {
            KindArg::Deployment => Self::Deployment,
            KindArg::Statefulset => Self::StatefulSet,
            KindArg::Daemonset => Self::DaemonSet,
        }
    }
}

/// Why, and whether it is recorded: what every changing command takes.
#[derive(Debug, clap::Args)]
pub struct Record {
    /// Why; recorded in the changelog when given.
    #[arg(long)]
    reason: Option<String>,
    #[command(flatten)]
    log: ChangelogFlags,
}

/// What the CLI is told in place of the question the MCP tool asks.
#[derive(Debug, Clone, Copy, clap::Args)]
pub struct GoOn {
    /// Go on although a compose project of the name runs on the node.
    #[arg(long)]
    beside_compose: bool,
    /// Go on although a StatefulSet deletes claims, with their data.
    #[arg(long)]
    delete_claims: bool,
}

#[derive(Debug, clap::Args)]
pub struct WorkloadArgs {
    /// The workload: `<namespace>/<name>`, exactly.
    workload: String,
    /// Needed only when workloads of two kinds have the name.
    #[arg(long, value_enum, ignore_case = true)]
    kind: Option<KindArg>,
    /// Needed only when several nodes run k3s.
    #[arg(long)]
    node: Option<String>,
}

/// k3s applications, workloads and jobs (the `homelab_k3s_*` tools).
///
/// An application is a directory of a node's manifests directory that holds a
/// kustomization. Reading what runs is `which`, `status`, `logs` and
/// `inspect`, as for docker.
#[derive(Debug, Subcommand)]
pub enum K3sCmd {
    /// What applying an application would change. Changes nothing.
    Diff {
        app: String,
        #[arg(long)]
        node: Option<String>,
        /// Also delete what the manifests no longer hold.
        #[arg(long)]
        prune: bool,
    },
    /// Apply an application and wait for its pods.
    Apply {
        app: String,
        #[command(flatten)]
        go_on: GoOn,
        #[arg(long)]
        node: Option<String>,
        /// Also delete what an earlier apply made and the manifests no longer
        /// hold; never a PersistentVolumeClaim.
        #[arg(long)]
        prune: bool,
        /// Seconds to wait for the pods, 0 to 300 [default: 60].
        #[arg(long)]
        wait_seconds: Option<u32>,
        #[command(flatten)]
        record: Record,
    },
    /// Delete an application's objects from the cluster. Its
    /// PersistentVolumeClaims and its manifests stay.
    Remove {
        app: String,
        #[arg(long)]
        node: Option<String>,
        /// Say what would be deleted, and delete nothing.
        #[arg(long)]
        preflight: bool,
        #[command(flatten)]
        record: Record,
    },
    /// Replace a workload's pods, as its update strategy does.
    Restart {
        #[command(flatten)]
        target: WorkloadArgs,
        #[arg(long)]
        wait_seconds: Option<u32>,
        #[command(flatten)]
        record: Record,
    },
    /// Scale a workload to no pods, remembering how many it had.
    Stop {
        #[command(flatten)]
        target: WorkloadArgs,
        #[command(flatten)]
        go_on: GoOn,
        #[arg(long)]
        wait_seconds: Option<u32>,
        #[command(flatten)]
        record: Record,
    },
    /// Bring back as many pods as before the stop.
    Start {
        #[command(flatten)]
        target: WorkloadArgs,
        #[command(flatten)]
        go_on: GoOn,
        #[arg(long)]
        wait_seconds: Option<u32>,
        #[command(flatten)]
        record: Record,
    },
    /// Scale a workload to `--replicas` pods.
    Scale {
        #[command(flatten)]
        target: WorkloadArgs,
        #[command(flatten)]
        go_on: GoOn,
        /// 0 to 100.
        #[arg(long)]
        replicas: u32,
        #[arg(long)]
        wait_seconds: Option<u32>,
        #[command(flatten)]
        record: Record,
    },
    /// Run a command in a running pod, as the container's own user.
    Exec {
        /// `<namespace>/<pod or workload>[/<container>]`, exactly.
        pod: String,
        #[arg(long)]
        node: Option<String>,
        /// Stop reading after this many seconds, 1 to 3600 [default: 60].
        #[arg(long)]
        timeout_secs: Option<u32>,
        /// Stop reading past this many bytes of output [default: 1048576].
        #[arg(long)]
        max_output_bytes: Option<u32>,
        #[command(flatten)]
        record: Record,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true, value_name = "ARGV")]
        argv: Vec<String>,
    },
    /// Whether a workload's containers are behind the image k3s holds.
    Check {
        #[command(flatten)]
        target: WorkloadArgs,
        /// Ask the registry too whether it has a newer one.
        #[arg(long)]
        registry: bool,
    },
    /// Make the manifests of a new application; `apply` then runs it.
    Create {
        /// Its name: a new directory in the node's manifests directory.
        app: String,
        /// The namespace its objects go in.
        #[arg(long)]
        namespace: String,
        /// The image, on `latest` unless --pin-reason says why not.
        #[arg(long)]
        image: String,
        /// Why the image is on another tag.
        #[arg(long)]
        pin_reason: Option<String>,
        /// The port it listens on: makes a Service and a readiness probe.
        #[arg(long)]
        port: Option<u16>,
        /// The HTTP path the probe asks.
        #[arg(long)]
        probe_path: Option<String>,
        /// The DNS name an Ingress routes to the port.
        #[arg(long)]
        host: Option<String>,
        /// An environment variable, KEY=value. Never a secret. Repeatable.
        #[arg(long = "env", value_name = "KEY=VALUE")]
        envs: Vec<String>,
        /// A volume, PATH=SIZE (`/data=5Gi`). Repeatable.
        #[arg(long, value_name = "PATH=SIZE")]
        storage: Vec<String>,
        /// Needed only when several nodes run k3s.
        #[arg(long)]
        node: Option<String>,
        #[command(flatten)]
        record: Record,
        /// The container's arguments, after `--`.
        #[arg(last = true)]
        argv: Vec<String>,
    },
    /// Pull a workload's images; `restart` then runs them.
    Pull {
        #[command(flatten)]
        target: WorkloadArgs,
        #[command(flatten)]
        record: Record,
    },
    /// Build a workload's images with the node's docker, as a compose project
    /// says, and give them to k3s; `restart` then runs them.
    Build {
        #[command(flatten)]
        target: WorkloadArgs,
        /// The compose project whose `build` sections make the images.
        #[arg(long)]
        service: String,
        #[arg(long)]
        no_cache: bool,
        /// Pull the base images first.
        #[arg(long)]
        pull: bool,
        #[command(flatten)]
        record: Record,
    },
    /// Write one file into a pod, with the `tar` of its image.
    CopyIn {
        /// `<namespace>/<pod or workload>[/<container>]`, exactly.
        pod: String,
        /// The path inside the container (absolute, in an existing directory).
        #[arg(long)]
        path: String,
        /// Read the file from this file. Not with --stdin.
        #[arg(long, value_name = "FILE", conflicts_with = "stdin")]
        from: Option<String>,
        /// Read the file from stdin.
        #[arg(long, required_unless_present = "from")]
        stdin: bool,
        /// Octal [default: the replaced file's, else 0644].
        #[arg(long)]
        mode: Option<String>,
        /// `uid:gid` [default: the replaced file's, else the container's user].
        #[arg(long)]
        owner: Option<String>,
        /// Replace a file that is already there.
        #[arg(long)]
        overwrite: bool,
        /// The sha256 the file must have.
        #[arg(long)]
        sha256: Option<String>,
        #[arg(long)]
        node: Option<String>,
        #[command(flatten)]
        record: Record,
    },
    /// Run a command in a new pod made like a workload's, and leave it.
    JobStart {
        #[command(flatten)]
        target: WorkloadArgs,
        /// Go on although a compose project of the name runs on the node.
        #[arg(long)]
        beside_compose: bool,
        /// The container to run as; needed only when there are several.
        #[arg(long)]
        container: Option<String>,
        #[command(flatten)]
        record: Record,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true, value_name = "ARGV")]
        argv: Vec<String>,
    },
    /// The jobs `job-start` made.
    JobStatus {
        /// One job, `<namespace>/<name>`; without it, all of them.
        job: Option<String>,
        #[arg(long)]
        node: Option<String>,
    },
    /// Delete a job with its pod and log. NOT undoable.
    JobRemove {
        /// `<namespace>/<name>`, as `job-start` printed.
        job: String,
        #[arg(long)]
        node: Option<String>,
        #[command(flatten)]
        record: Record,
    },
    /// The secrets of an application, by name and length: the files in the
    /// `secrets/` its kustomization reads (`homelab_secret_list` with `app`).
    SecretList {
        app: String,
        #[arg(long)]
        node: Option<String>,
    },
    /// Write a secret of an application from a 1Password reference
    /// (`homelab_secret_set` with `app`). An existing one is replaced.
    SecretSet {
        #[command(flatten)]
        secret: SecretArgs,
        /// The 1Password reference, `op://vault/item/field`.
        #[arg(long)]
        op_ref: String,
        /// Store the value as it is (`none`) or an Argon2id PHC hash of it.
        #[arg(long, value_enum)]
        transform: Option<SecretTransformArg>,
        #[command(flatten)]
        record: Record,
    },
    /// Have the node draw a random secret for an application
    /// (`homelab_secret_generate` with `app`).
    SecretGenerate {
        #[command(flatten)]
        secret: SecretArgs,
        /// Random bytes to draw, 16 to 64 [default: 32].
        #[arg(long)]
        bytes: Option<u32>,
        /// How the bytes are written [default: hex].
        #[arg(long, value_enum)]
        alphabet: Option<SecretAlphabetArg>,
        /// Overwrite an existing value.
        #[arg(long)]
        replace: bool,
        #[command(flatten)]
        record: Record,
    },
    /// Copy a secret to an application, from another one or from a compose
    /// project on the same node (`homelab_secret_copy` with `to_app`).
    SecretCopy {
        /// The secret that is written.
        #[command(flatten)]
        secret: SecretArgs,
        /// The application the value is read from.
        #[arg(long, required_unless_present = "from_service")]
        from_app: Option<String>,
        /// The compose project the value is read from.
        #[arg(long, conflicts_with = "from_app")]
        from_service: Option<String>,
        #[arg(long)]
        from_name: String,
        /// The env key to copy; given exactly when `--key` is.
        #[arg(long)]
        from_key: Option<String>,
        /// Overwrite an existing value.
        #[arg(long)]
        replace: bool,
        #[command(flatten)]
        record: Record,
    },
    /// Delete a secret of an application, or one key of an env file
    /// (`homelab_secret_delete` with `app`).
    SecretDelete {
        #[command(flatten)]
        secret: SecretArgs,
        /// Say what would be deleted, and delete nothing.
        #[arg(long)]
        preflight: bool,
        #[command(flatten)]
        record: Record,
    },
}

/// A secret of an application: a file in its `secrets/`.
#[derive(Debug, clap::Args)]
pub struct SecretArgs {
    /// The application.
    app: String,
    /// Needed only when several nodes run k3s.
    #[arg(long)]
    node: Option<String>,
    /// The file's name.
    #[arg(long)]
    name: String,
    /// One key of the env file `--name` (ending `.env`), written as
    /// `KEY=value`, which is how kustomize reads it.
    #[arg(long)]
    key: Option<String>,
}

/// A secret as a command named it: its key, and the application it is in.
type Secret = (Option<EnvKey>, AppSecrets);

async fn secret_of(c: &Cluster<'_>, a: &SecretArgs) -> Result<Secret> {
    let app = write::app(&a.app)?;
    let key = crate::node_cmds::env_key_arg(a.key.as_deref())?;
    let node = c.node(a.node.as_deref())?;
    Ok((key, c.app_secrets(&node, &app).await?))
}

/// Run `cmd`; its result, as the MCP tool gives it.
///
/// # Errors
///
/// As the operation in [`write`].
pub async fn execute(cmd: K3sCmd, env: &Env<'_>) -> Result<Value> {
    let scope = Scope::Admin;
    let c = Cluster {
        runner: env.runner.as_ref(),
        inv: env.inv,
        cfg: env.cfg,
        scope: &scope,
    };
    let git = GitRepo::new(&env.cfg.state_root);
    let guard = tokio::sync::RwLock::new(());
    let recorder = |r: Record| (r.reason, r.log.mode());
    macro_rules! record {
        ($r:expr, $op:literal, $node:expr, $subject:expr, $run:expr) => {{
            let (reason, mode) = recorder($r);
            let rec = Recorder {
                cfg: env.cfg,
                git: &git,
                guard: &guard,
                reason: reason.as_deref(),
                mode,
            };
            let subject: String = $subject;
            let change = Change {
                op: $op,
                node: $node,
                subject: &subject,
            };
            rec.run(change, $run).await?
        }};
    }
    match cmd {
        K3sCmd::Diff { app, node, prune } => {
            let app = write::app(&app)?;
            let node = c.node(node.as_deref())?;
            let plan = c.diff(&node, &app, prune).await?;
            let sources = plan.standards.as_ref();
            let standards = manifests::report(load_standards(env)?.as_ref(), &node, &app, sources);
            Ok(write::plan_body(&node, &app, &plan, standards.as_ref()))
        }
        K3sCmd::Apply {
            app,
            go_on,
            node,
            prune,
            wait_seconds,
            record,
        } => {
            let app = write::app(&app)?;
            let wait = write::wait(wait_seconds)?;
            let node = c.node(node.as_deref())?;
            let plan = c.diff(&node, &app, prune).await?;
            let sources = plan.standards.as_ref();
            let standards = manifests::report(load_standards(env)?.as_ref(), &node, &app, sources);
            refuse_claims(go_on, &plan.claims)?;
            beside_compose(
                &c,
                &node,
                &write::compose_names(&app, &plan),
                go_on.beside_compose,
            )
            .await?;
            let (done, changelog) = record!(
                record,
                "apply",
                &node,
                format!("application {} applied", app.as_str()),
                c.apply(&node, &app, prune, plan.digest.clone())
            );
            let mut body = write::plan_body(&node, &app, &done.plan, standards.as_ref());
            body["pruned"] = json!(done.pruned);
            body["changelog"] = changelog;
            c.outcome(&node, &done.plan.workloads, wait)
                .await
                .attach(&mut body);
            Ok(body)
        }
        K3sCmd::Remove {
            app,
            node,
            preflight,
            record,
        } => {
            let app = write::app(&app)?;
            let node = c.node(node.as_deref())?;
            let found = c.remove(&node, &app, None).await?;
            if preflight {
                return Ok(write::removed_body(&node, &app, &found));
            }
            let (done, changelog) = record!(
                record,
                "remove",
                &node,
                format!("application {} removed", app.as_str()),
                c.remove(&node, &app, Some(found.digest.clone()))
            );
            let mut body = write::removed_body(&node, &app, &done);
            body["changelog"] = changelog;
            Ok(body)
        }
        K3sCmd::SecretList { app, node } => {
            let app = write::app(&app)?;
            let node = c.node(node.as_deref())?;
            Ok(c.app_secrets(&node, &app).await?.to_value())
        }
        K3sCmd::SecretSet {
            secret,
            op_ref,
            transform,
            record,
        } => {
            let op_ref = OpRef::parse(&op_ref)?;
            let resolver =
                env.op_resolver
                    .as_ref()
                    .ok_or_else(|| HlError::SecretBackendUnavailable {
                        message: "no 1Password service-account token is configured".to_string(),
                    })?;
            let (key, at) = secret_of(&c, &secret).await?;
            let target = SecretTarget {
                name: &secret.name,
                key: key.as_ref(),
            };
            let req = AppSecretSet {
                target,
                op_ref: &op_ref,
                resolver: resolver.as_ref(),
                transform: transform.map_or(SecretTransform::None, SecretTransform::from),
            };
            let (done, changelog) = record!(
                record,
                "secret.set",
                &at.node,
                at.subject(&target),
                c.app_secret_set(&at, req)
            );
            Ok(done.to_value(&at, &target, None, changelog))
        }
        K3sCmd::SecretGenerate {
            secret,
            bytes,
            alphabet,
            replace,
            record,
        } => {
            let bytes = secret_bytes(bytes)?;
            let alphabet = alphabet.map_or(SecretAlphabet::default(), SecretAlphabet::from);
            let (key, at) = secret_of(&c, &secret).await?;
            let target = SecretTarget {
                name: &secret.name,
                key: key.as_ref(),
            };
            let (done, changelog) = record!(
                record,
                "secret.generate",
                &at.node,
                at.subject(&target),
                c.app_secret_generate(&at, target, bytes, alphabet, replace)
            );
            Ok(done.to_value(&at, &target, None, changelog))
        }
        K3sCmd::SecretCopy {
            secret,
            from_app,
            from_service,
            from_name,
            from_key,
            replace,
            record,
        } => {
            let from_key = crate::node_cmds::env_key_arg(from_key.as_deref())?;
            let from = SecretTarget {
                name: &from_name,
                key: from_key.as_ref(),
            };
            let (key, at) = secret_of(&c, &secret).await?;
            let target = SecretTarget {
                name: &secret.name,
                key: key.as_ref(),
            };
            check_copy_shape(&from, &target)?;
            let mut shown = json!({"name": from_name, "key": from.key.map(EnvKey::as_str)});
            let (source, place) = match from_service {
                Some(service) => {
                    let node = Some(at.node.as_str());
                    let found =
                        which(env.runner.as_ref(), env.inv, env.cfg, &service, node).await?;
                    let project = resolve_target(found.matches, node)?.project;
                    shown["service"] = json!(project);
                    let source = secrets::from_project(&project, &from)?;
                    (source, format!("project {project}"))
                }
                None => {
                    let app = write::app(&from_app.unwrap_or_default())?;
                    shown["app"] = json!(app);
                    let source = secrets::from_app(&app, &from)?;
                    (source, format!("application {}", app.as_str()))
                }
            };
            let (done, changelog) = record!(
                record,
                "secret.copy",
                &at.node,
                format!("{} from {place}: {from_name}", at.subject(&target)),
                c.app_secret_copy(&at, source, target, replace)
            );
            Ok(done.to_value(&at, &target, Some(shown), changelog))
        }
        K3sCmd::SecretDelete {
            secret,
            preflight,
            record,
        } => {
            let (key, at) = secret_of(&c, &secret).await?;
            check_delete_target(&secret.name, key.as_ref())?;
            let target = SecretTarget {
                name: &secret.name,
                key: key.as_ref(),
            };
            if preflight {
                return Ok(at.delete_preflight(&target));
            }
            let (done, changelog) = record!(
                record,
                "secret.delete",
                &at.node,
                at.subject(&target),
                c.app_secret_delete(&at, target)
            );
            Ok(done.to_value(&at, &target, changelog))
        }
        K3sCmd::Restart {
            target,
            wait_seconds,
            record,
        } => {
            // It neither starts a stopped workload nor deletes a claim.
            let go_on = GoOn {
                beside_compose: false,
                delete_claims: false,
            };
            let action = ScaleAction::Restart;
            scale(&c, env, target, action, go_on, wait_seconds, record).await
        }
        K3sCmd::Stop {
            target,
            go_on,
            wait_seconds,
            record,
        } => {
            let action = ScaleAction::Stop;
            scale(&c, env, target, action, go_on, wait_seconds, record).await
        }
        K3sCmd::Start {
            target,
            go_on,
            wait_seconds,
            record,
        } => {
            let action = ScaleAction::Start;
            scale(&c, env, target, action, go_on, wait_seconds, record).await
        }
        K3sCmd::Scale {
            target,
            go_on,
            replicas,
            wait_seconds,
            record,
        } => {
            let to = ScaleAction::To(replicas);
            scale(&c, env, target, to, go_on, wait_seconds, record).await
        }
        K3sCmd::Exec {
            pod,
            node,
            timeout_secs,
            max_output_bytes,
            record,
            argv,
        } => {
            let req = hlctrl_core::node_ops::exec_request(
                &argv,
                None,
                None,
                timeout_secs,
                max_output_bytes,
            )?;
            let k = c.container(&pod, node.as_deref()).await?;
            let (out, changelog) = record!(
                record,
                "exec",
                &k.node,
                write::command_subject(&k.qualified(), &argv),
                c.exec(&k, req)
            );
            Ok(write::exec_body(&k, &out, changelog))
        }
        K3sCmd::Check { target, registry } => {
            let registry = registry
                .then(hlctrl_compose::registry::RegistryClient::from_env)
                .transpose()
                .map_err(|e| HlError::Config(hlctrl_core::error::error_chain(&e)))?;
            let w = c
                .workload(
                    &target.workload,
                    target.kind.map(Into::into),
                    target.node.as_deref(),
                )
                .await?;
            let got = hlctrl_compose::k3s::check_workload(&c, &w, registry.as_ref()).await?;
            let errors: Vec<Value> = got
                .errors
                .iter()
                .map(hlctrl_compose::checker::container_error)
                .collect();
            Ok(json!({"checks": got.checks, "errors": errors}))
        }
        K3sCmd::Create {
            app,
            namespace,
            image,
            pin_reason,
            port,
            probe_path,
            host,
            envs,
            storage,
            node,
            record,
            argv,
        } => {
            let spec = AppSpec {
                app,
                namespace,
                image,
                pin_reason,
                port,
                probe_path,
                host,
                env: pairs("--env", &envs)?.into_iter().collect(),
                storage: pairs("--storage", &storage)?
                    .into_iter()
                    .map(|(path, size)| Storage { path, size })
                    .collect(),
                argv,
            };
            let name = write::app(&spec.app)?;
            let node = c.node(node.as_deref())?;
            let (done, changelog) = record!(
                record,
                "create",
                &node,
                scaffold::created_subject(&name),
                c.create(&node, &spec)
            );
            scaffold::created_body(&node, &spec, &done, changelog)
        }
        K3sCmd::Pull { target, record } => {
            let w = c
                .workload(
                    &target.workload,
                    target.kind.map(Into::into),
                    target.node.as_deref(),
                )
                .await?;
            let done = c.pull(&w).await?;
            let subject = write::images_subject(&w, &done);
            let ((), changelog) = record!(record, "pull", &w.node, subject, async { Ok(()) });
            Ok(write::pull_body(&w, &done, changelog))
        }
        K3sCmd::Build {
            target,
            service,
            no_cache,
            pull,
            record,
        } => {
            let w = c
                .workload(
                    &target.workload,
                    target.kind.map(Into::into),
                    target.node.as_deref(),
                )
                .await?;
            let entry = env.inv.get(&w.node).ok_or_else(|| HlError::UnknownNode {
                node: w.node.clone(),
            })?;
            let project = hlctrl_compose::model::ComposeTarget::new(
                &w.node,
                &service,
                &entry.ssh_host,
                &env.cfg.deploy_user,
                "",
                crate::CLI_CALLER,
            );
            // As `hlctrl compose rebuild`: the findings warn, and the record
            // the build leaves is copied to the history.
            let standards =
                hlctrl_core::standards::StandardsConfig::load(&env.cfg.server_config_path())
                    .map_err(|e| HlError::InvalidInput {
                        message: format!("the compose standards of server.yaml: {e}"),
                    })?;
            if standards.as_ref().is_some_and(|c| c.enabled) {
                let said = crate::compose_ops::standards_of(
                    env.runner.as_ref(),
                    standards.as_ref(),
                    &project,
                    entry.lan_ip,
                );
                crate::warn_standards(&project.key, &said.await);
            }
            let (tx, mut rx) = tokio::sync::mpsc::channel(64);
            let show = async {
                while let Some(e) = rx.recv().await {
                    if let hlctrl_compose::event::RunEvent::Output { line, .. } = e {
                        eprintln!("{}", hlctrl_core::display_escape::escape_line(&line));
                    }
                }
            };
            let opts = hlctrl_compose::model::BuildOpts { no_cache, pull };
            let run = hlctrl_compose::k3s::build(env.runner.as_ref(), &c, &w, &project, opts, tx);
            let (built, ()) = tokio::join!(run, show);
            let built = built?;
            let reason = record.reason.clone();
            let changelog = match &built.loaded {
                Some(done) => {
                    let subject = write::images_subject(&w, done);
                    record!(record, "build", &w.node, subject, async { Ok(()) }).1
                }
                None => json!({"logged": false, "reason": "not_run"}),
            };
            let mut body = hlctrl_compose::k3s::build_body(&w, &built, changelog);
            if built.build.success
                && let Ok(name) = hlctrl_priv::proto::types::ProjectName::parse(&service)
            {
                body["history"] = crate::baseline_history::history_of(
                    env.cfg,
                    env.runner.as_ref(),
                    &w.node,
                    &entry.ssh_host,
                    &name,
                    "hlctrl k3s build",
                    reason.as_deref(),
                )
                .await;
            }
            Ok(body)
        }
        K3sCmd::CopyIn {
            pod,
            path,
            from,
            stdin: _,
            mode,
            owner,
            overwrite,
            sha256,
            node,
            record,
        } => {
            let bytes = match &from {
                Some(f) => crate::node_cmds::read_bounded_file(f),
                None => crate::node_cmds::read_bounded(std::io::stdin()),
            }
            .map_err(|e| HlError::InvalidInput {
                message: format!("{e:#}"),
            })?;
            let req = hlctrl_core::node_ops::copy_in_request(
                &path,
                mode.as_deref(),
                owner.as_deref(),
                overwrite,
                &bytes,
                sha256.as_deref(),
            )?;
            let k = c.container(&pod, node.as_deref()).await?;
            let (reason, mode) = recorder(record);
            let run = c.copy_in(&k, req, &bytes);
            Ok(hlctrl_core::node_ops::run_recorded_copy_in(
                env.cfg,
                &git,
                &guard,
                "k3s",
                reason.as_deref(),
                mode,
                run,
            )
            .await?)
        }
        K3sCmd::JobStart {
            target,
            beside_compose: go_on,
            container,
            record,
            argv,
        } => {
            let args = write::job_argv(&argv)?;
            let w = resolve(&c, &target).await?;
            let called = [w.workload.name.clone()].into();
            beside_compose(&c, &w.node, &called, go_on).await?;
            let (job, changelog) = record!(
                record,
                "job",
                &w.node,
                write::command_subject(&format!("job of {}", w.label()), &argv),
                c.job_start(&w, container.as_deref(), args)
            );
            Ok(write::job_body(&w.node, &job, changelog))
        }
        K3sCmd::JobStatus { job, node } => {
            let node = c.node(node.as_deref())?;
            let jobs = match job {
                Some(j) => vec![c.job(&node, &j).await?],
                None => c.jobs(&node).await?,
            };
            Ok(json!({"node": node, "jobs": jobs}))
        }
        K3sCmd::JobRemove { job, node, record } => {
            let node = c.node(node.as_deref())?;
            let found = c.job(&node, &job).await?;
            let (gone, changelog) = record!(
                record,
                "job_remove",
                &node,
                format!("job {job} removed"),
                c.job_remove(&node, &found)
            );
            Ok(json!({"node": node, "removed": gone, "changelog": changelog}))
        }
    }
}

/// # Errors
///
/// [`HlError::InvalidInput`] when claims go and the caller did not say so.
/// The `standards` section of `server.yaml`, as the server reads it.
fn load_standards(env: &Env<'_>) -> Result<Option<StandardsConfig>> {
    StandardsConfig::load(&env.cfg.server_config_path())
        .map_err(|e| HlError::Config(hlctrl_core::error::error_chain(&e)))
}

fn pairs(flag: &str, given: &[String]) -> Result<Vec<(String, String)>> {
    given
        .iter()
        .map(|s| {
            let (k, v) = s.split_once('=').ok_or_else(|| HlError::InvalidInput {
                message: format!("{flag} {s:?} is not NAME=VALUE"),
            })?;
            Ok((k.to_string(), v.to_string()))
        })
        .collect()
}

fn refuse_claims(go_on: GoOn, claims: &[ObjectRef]) -> Result<()> {
    if go_on.delete_claims || claims.is_empty() {
        return Ok(());
    }
    Err(claims_error(claims))
}

fn claims_error(claims: &[ObjectRef]) -> HlError {
    let what: Vec<String> = claims.iter().map(ToString::to_string).collect();
    HlError::InvalidInput {
        message: format!(
            "this deletes {} with their data: pass --delete-claims to go on",
            what.join(", ")
        ),
    }
}

/// Before k3s starts what is called one of `names`: refuse when compose on
/// the node runs it, unless the caller said to go on. Docker that cannot be
/// asked is a warning on stderr.
///
/// # Errors
///
/// [`HlError::Denied`], rule `runs_in_compose`.
async fn beside_compose(
    c: &Cluster<'_>,
    node: &str,
    names: &std::collections::BTreeSet<String>,
    go_on: bool,
) -> Result<()> {
    if go_on {
        return Ok(());
    }
    match c.compose_running(node, names).await {
        Ok(p) if p.is_empty() => Ok(()),
        Ok(p) => {
            let mut e = write::runs_in_compose(node, &p);
            if let HlError::Denied { message, .. } = &mut e {
                message.push_str(" (--beside-compose goes on)");
            }
            Err(e)
        }
        Err(e) => {
            eprintln!(
                "warning: docker on {node} could not be asked whether compose runs it too: {}",
                hlctrl_core::display_escape::escape_line(&hlctrl_core::error::error_chain(&e))
            );
            Ok(())
        }
    }
}

async fn resolve(c: &Cluster<'_>, t: &WorkloadArgs) -> Result<write::Workload> {
    c.workload(&t.workload, t.kind.map(Into::into), t.node.as_deref())
        .await
}

async fn scale(
    c: &Cluster<'_>,
    env: &Env<'_>,
    target: WorkloadArgs,
    action: ScaleAction,
    go_on: GoOn,
    wait_seconds: Option<u32>,
    record: Record,
) -> Result<Value> {
    let wait = write::wait(wait_seconds)?;
    let w = resolve(c, &target).await?;
    if write::starts(action) {
        let called = [w.workload.name.clone()].into();
        beside_compose(c, &w.node, &called, go_on.beside_compose).await?;
    }
    let git = GitRepo::new(&env.cfg.state_root);
    let guard = tokio::sync::RwLock::new(());
    let mode = record.log.mode();
    let rec = Recorder {
        cfg: env.cfg,
        git: &git,
        guard: &guard,
        reason: record.reason.as_deref(),
        mode,
    };
    let subject = format!("{}: {}", w.label(), write::action_word(action));
    let change = Change {
        op: "scale",
        node: &w.node,
        subject: &subject,
    };
    let (done, changelog) = rec
        .run(change, c.scale(&w, action, go_on.delete_claims))
        .await
        .map_err(|e| match write::claims_of(&e) {
            Some(c) => claims_error(&c),
            None => e,
        })?;
    let mut body = write::scale_body(&w, action, &done, changelog);
    let objects: [ObjectRef; 1] = [w.object()];
    c.outcome(&w.node, &objects, wait).await.attach(&mut body);
    Ok(body)
}

/// Before compose starts `projects` (node, project): refuse one that k3s on
/// its node runs already, unless the caller said to go on. A k3s that cannot
/// be asked is a warning on stderr.
///
/// # Errors
///
/// [`HlError::Denied`], rule `runs_on_k3s`, for the first that is.
pub async fn refuse_beside_k3s(
    runner: &dyn hlctrl_core::ssh::SshRunner,
    inv: &hlctrl_core::inventory::Inventory,
    cfg: &hlctrl_core::config::Config,
    projects: &[(String, String)],
) -> std::result::Result<Vec<String>, HlError> {
    let scope = Scope::Admin;
    let c = Cluster {
        runner,
        inv,
        cfg,
        scope: &scope,
    };
    let mut warnings = Vec::new();
    for (node, project) in projects {
        if !inv.get(node).is_some_and(|e| e.kubernetes) {
            continue;
        }
        match c.running_as(node, project).await {
            Ok(on) if on.is_empty() => {}
            Ok(on) => return Err(write::runs_on_k3s(node, project, &on)),
            Err(e) => warnings.push(format!(
                "{node} runs k3s, which could not be asked whether it runs {project} too: {}",
                hlctrl_core::error::error_chain(&e)
            )),
        }
    }
    Ok(warnings)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use clap::Parser;
    use hlctrl_core::config::Config;
    use hlctrl_core::inventory::Inventory;
    use hlctrl_core::priv_client::proto::docker_ops::{ComposeBuild, CopyInResult, ExitResult};
    use hlctrl_core::priv_client::proto::kube_ops::{KubeList, KubeListResult, WorkloadRow};
    use hlctrl_core::priv_client::proto::kube_write::{
        KubeApplied, KubeApply, KubeCopyIn, KubeCreate, KubeCreated, KubeDiff, KubeImage,
        KubeImageLoad, KubeJob, KubeJobList, KubeJobListResult, KubeJobRemove, KubePlan, KubePull,
        KubeRemove, KubeRemoved, KubeRole, KubeScale, KubeScaled,
    };
    use hlctrl_core::priv_client::proto::method::Method;
    use hlctrl_core::priv_client::proto::stream::{Sha256Hex, StreamIn};
    use hlctrl_core::priv_client::testing::FakeHelper;

    use super::*;

    #[derive(Debug, Parser)]
    struct Harness {
        #[command(subcommand)]
        cmd: K3sCmd,
    }

    fn inventory() -> Inventory {
        Inventory::from_str(
            "nodes:\n  box4:\n    ssh_host: box4\n    ssh_user: admin\n    kubernetes: true\n  \
             box5:\n    ssh_host: box5\n    ssh_user: admin\n",
        )
        .unwrap()
    }

    fn lab() -> FakeHelper {
        let digest = || Sha256Hex::parse(&"a".repeat(64)).unwrap();
        let plan = move || KubePlan {
            digest: digest(),
            changes: vec![],
            unchanged: 2,
            items: vec![],
            unmanaged: vec![],
            orphans: vec![],
            claims: vec![],
            namespaces: vec!["media".into()],
            workloads: vec![],
            standards: None,
        };
        let job = || KubeJob {
            namespace: "media".into(),
            name: "web-job-1".into(),
            workload: "Deployment web".into(),
            state: "succeeded".into(),
            started_at: String::new(),
            finished_at: String::new(),
        };
        let h = FakeHelper::new();
        h.on::<KubeList, _>(|p| {
            assert_eq!(p.role, KubeRole::Admin);
            Ok(KubeListResult {
                workloads: vec![WorkloadRow {
                    namespace: "media".into(),
                    kind: "Deployment".into(),
                    name: "web".into(),
                    uid: "u-1".into(),
                    desired: 1,
                    ready: 1,
                    settled: true,
                    privileged: false,
                    host_paths: vec![],
                }],
                pods: vec![
                    serde_json::from_value(json!({
                    "namespace": "media", "name": "web-1", "uid": "p-1",
                    "workload": {"kind": "Deployment", "name": "web"}, "phase": "Running",
                    "status": "Running", "ready": true, "created_at": "",
                    "containers": [{"name": "web", "image": "web:latest",
                                    "image_id": "web@sha256:d1", "state": "running",
                                    "ready": true, "restarts": 0}]}))
                    .unwrap(),
                ],
                truncated: false,
            })
        });
        h.on::<KubeDiff, _>(move |_| Ok(plan()));
        h.on::<KubeApply, _>(move |p| {
            assert_eq!(p.expected_digest, Some(digest()));
            Ok(KubeApplied {
                plan: plan(),
                pruned: vec![],
            })
        });
        h.on::<KubeRemove, _>(move |p| {
            assert_eq!(p.dry_run, p.expected_digest.is_none());
            Ok(KubeRemoved {
                digest: digest(),
                namespaces: vec!["media".into()],
                objects: vec![],
                claims: vec![],
                kept: vec![],
                unmanaged: vec![],
            })
        });
        h.on::<KubeScale, _>(|_| {
            Ok(KubeScaled {
                changed: true,
                replicas: Some(3),
            })
        });
        h.on::<KubeJobList, _>(move |_| Ok(KubeJobListResult { jobs: vec![job()] }));
        h.on::<KubeJobRemove, _>(move |_| Ok(job()));
        h
    }

    async fn run(h: &FakeHelper, args: &[&str]) -> Result<Value> {
        let argv = std::iter::once("k3s").chain(args.iter().copied());
        let cmd = Harness::try_parse_from(argv).expect("arguments").cmd;
        let (inv, cfg) = (inventory(), Config::with_state_root("/nonexistent"));
        let env = Env {
            inv: &inv,
            cfg: &cfg,
            runner: Arc::new(h.clone()),
            op_resolver: None,
            infra_issues: None,
            infra_missing: Vec::new(),
        };
        execute(cmd, &env).await
    }

    #[tokio::test]
    async fn an_apply_is_of_the_plan_that_was_made() {
        let h = lab();
        let out = run(&h, &["diff", "web"]).await.unwrap();
        assert_eq!(out["node"], "box4");
        assert!(h.calls_of(Method::KubeApply).is_empty());
        let out = run(&h, &["apply", "web"]).await.unwrap();
        assert_eq!(out["unchanged"], 2);
        assert_eq!(out["changelog"]["logged"], false);
        assert_eq!(h.calls_of(Method::KubeApply).len(), 1);
    }

    #[tokio::test]
    async fn a_preflight_deletes_nothing() {
        let h = lab();
        run(&h, &["remove", "web", "--preflight"]).await.unwrap();
        assert_eq!(h.calls_of(Method::KubeRemove).len(), 1);
        run(&h, &["remove", "web"]).await.unwrap();
        let calls = h.calls_of(Method::KubeRemove);
        assert_eq!(calls.len(), 3);
        assert!(calls[2].params.get("dry_run").is_none());
    }

    #[tokio::test]
    async fn lifecycle_and_jobs() {
        let h = lab();
        let out = run(&h, &["scale", "media/web", "--replicas", "3"])
            .await
            .unwrap();
        assert_eq!(out["action"], "scale to 3");
        assert_eq!(out["settled"], true);
        for verb in ["restart", "stop", "start"] {
            let out = run(&h, &[verb, "media/web"]).await.unwrap();
            assert_eq!(out["action"], verb);
        }
        assert!(matches!(
            run(&h, &["stop", "web"]).await,
            Err(HlError::InvalidInput { .. })
        ));
        let out = run(&h, &["job-status"]).await.unwrap();
        assert_eq!(out["jobs"][0]["state"], "succeeded");
        assert!(matches!(
            run(&h, &["job-remove", "media/other"]).await,
            Err(HlError::NotFound { .. })
        ));
        run(&h, &["job-remove", "media/web-job-1"]).await.unwrap();
        assert_eq!(h.calls_of(Method::KubeJobRemove).len(), 1);
    }

    /// What compose runs already is not started in k3s, nor a claim lost,
    /// unless the flag says so.
    #[tokio::test]
    async fn what_the_owner_is_to_say() {
        use hlctrl_core::priv_client::proto::docker_ops::DockerPs;
        use hlctrl_core::priv_client::proto::{ErrorKind, HelperError};
        let h = lab();
        h.on::<DockerPs, _>(|_| {
            Ok(vec![
                serde_json::from_value(json!({"id": "0".repeat(64), "name": "web",
                    "state": "running", "status": "Up", "image": "web:latest",
                    "project": "web", "service": "web", "working_dir": "/srv/web",
                    "config_files": ["/srv/web/compose.yaml"], "ports": []}))
                .unwrap(),
            ])
        });
        for args in [
            &["start", "media/web"][..],
            &["scale", "media/web", "--replicas", "1"],
            &["job-start", "media/web", "--", "id"],
        ] {
            let e = run(&h, args).await.unwrap_err();
            assert!(e.to_string().contains("--beside-compose"), "{e}");
        }
        assert!(h.calls_of(Method::KubeScale).is_empty());
        run(&h, &["start", "media/web", "--beside-compose"])
            .await
            .unwrap();
        h.on::<KubeScale, _>(|p| {
            if p.delete_claims {
                return Ok(KubeScaled {
                    changed: true,
                    replicas: Some(0),
                });
            }
            Err(HelperError::new(ErrorKind::Conflict, "claims go")
                .with("reason", "deletes_claims")
                .with(
                    "claims",
                    json!([{"kind": "PersistentVolumeClaim", "namespace": "media",
                            "name": "d-web-0"}]),
                ))
        });
        let e = run(&h, &["stop", "media/web"]).await.unwrap_err();
        assert!(e.to_string().contains("media/d-web-0"), "{e}");
        run(&h, &["stop", "media/web", "--delete-claims"])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_new_application() {
        let h = lab();
        h.on::<KubeCreate, _>(|p| {
            assert!(
                p.manifests.contains("mountPath: /data\n"),
                "{}",
                p.manifests
            );
            assert!(p.manifests.contains("value: a=b\n"), "{}", p.manifests);
            Ok(KubeCreated {
                dir: "/srv/k3s/blog".into(),
                kustomization: "namespace: media\n".into(),
            })
        });
        let base = ["create", "blog", "--namespace", "media", "--image", "blog"];
        let more = ["--env", "X=a=b", "--storage", "/data=5Gi", "--", "serve"];
        let out = run(&h, &[&base[..], &more].concat()).await.unwrap();
        assert_eq!(out["dir"], "/srv/k3s/blog", "{out}");
        assert_eq!(out["next"][0]["tool"], "homelab_k3s_diff", "{out}");
        let e = run(&h, &[&base[..], &["--env", "X"]].concat()).await;
        assert!(matches!(e, Err(HlError::InvalidInput { .. })), "{e:?}");
        assert_eq!(h.calls_of(Method::KubeCreate).len(), 1);
    }

    /// An image is compared, pulled, and built by a compose project.
    #[tokio::test]
    async fn images_of_a_workload() {
        let h = lab();
        h.on::<KubeImage, _>(|_| {
            let image = json!({"id": "sha256:c1", "repo_digests": ["web@sha256:d1"],
                               "os": "linux", "arch": "amd64"});
            Ok(serde_json::from_value(image).unwrap())
        });
        let out = run(&h, &["check", "media/web"]).await.unwrap();
        assert_eq!(out["checks"][0]["is_stale"], false, "{out}");

        let images = || {
            let state = json!({"images": [{"image": "web:latest", "id": "sha256:c1",
                                           "changed": true}]});
            Ok(serde_json::from_value(state).unwrap())
        };
        h.on::<KubePull, _>(move |_| images());
        h.on::<KubeImageLoad, _>(move |p| {
            assert_eq!(p.project.as_str(), "site");
            images()
        });
        h.on::<ComposeBuild, _>(|p| {
            assert!(p.pull && !p.no_cache);
            Ok(ExitResult {
                exit_code: 0,
                redactions: 0,
            })
        });
        let out = run(&h, &["pull", "media/web"]).await.unwrap();
        assert_eq!(out["next"][0]["args"]["action"], "restart", "{out}");
        let args = ["build", "media/web", "--service", "site", "--pull"];
        let out = run(&h, &args).await.unwrap();
        assert_eq!(out["images"][0]["changed"], true, "{out}");
    }

    #[tokio::test]
    async fn a_file_into_a_pod() {
        let h = lab();
        h.on_ctx::<KubeCopyIn, _>(|ctx, p| {
            ctx.read_input(&StreamIn::for_bytes(b"hello"))?;
            Ok(CopyInResult {
                path: p.file.path,
                size: p.file.size.get(),
                sha256: p.file.sha256,
                verified: true,
                replaced: p.file.overwrite,
            })
        });
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "hello").unwrap();
        let from = file.path().to_str().unwrap();
        let args = [
            "copy-in",
            "media/web",
            "--path",
            "/etc/app.conf",
            "--from",
            from,
            "--overwrite",
            "--mode",
            "640",
        ];
        let out = run(&h, &args).await.unwrap();
        assert_eq!(out["verified"], true, "{out}");
        assert_eq!(out["replaced"], true, "{out}");
        let sent = &h.calls_of(Method::KubeCopyIn)[0].params;
        assert_eq!(sent["role"], "admin", "{sent}");
        assert_eq!(sent["file"]["mode"], 0o640, "{sent}");
    }

    #[tokio::test]
    async fn secrets_of_an_application() {
        use hlctrl_core::priv_client::proto::fs_ops::SecretPutResult;
        use hlctrl_core::priv_client::proto::kube_write::{
            KubeSecretCopy, KubeSecretDelete, KubeSecretGenerate, KubeSecretList,
            KubeSecretListResult,
        };
        use hlctrl_core::priv_client::proto::types::Mutated;
        let h = lab();
        // No root of the policy holds the manifests: nothing to snapshot.
        h.with_policy(hlctrl_core::priv_client::testing::policy(
            &[("apps", "/srv/apps", true)],
            Default::default(),
        ));
        h.on::<KubeSecretList, _>(|p| {
            Ok(KubeSecretListResult {
                dir: format!("/srv/k3s/{}", p.app.as_str()),
                namespace: None,
                entries: vec![],
            })
        });
        let put = || SecretPutResult {
            created: true,
            replaced: false,
            before: None,
            after: None,
        };
        h.on::<KubeSecretGenerate, _>(move |p| {
            assert_eq!(p.to.key.as_ref().map(EnvKey::as_str), Some("PW"));
            Ok(put())
        });
        h.on::<KubeSecretCopy, _>(move |_| Ok(put()));
        h.on::<KubeSecretDelete, _>(|_| {
            Ok(Mutated {
                before: None,
                after: None,
            })
        });
        let out = run(&h, &["secret-list", "web"]).await.unwrap();
        assert_eq!(out["path"], "/srv/k3s/web/secrets");
        let of = ["web", "--name", "a.env", "--key", "PW"];
        let out = run(&h, &[&["secret-generate"][..], &of].concat())
            .await
            .unwrap();
        assert_eq!(out["next"][0]["args"]["app"], "web", "{out}");
        assert!(out["snapshot"].is_null(), "{out}");
        let from = ["--from-app", "b", "--from-name", "b.env"];
        let copy = [&["secret-copy"][..], &of, &from].concat();
        assert!(run(&h, &copy).await.is_err(), "a key from a whole file");
        let out = run(&h, &[&copy[..], &["--from-key", "K"]].concat())
            .await
            .unwrap();
        assert_eq!(out["from"]["app"], "b", "{out}");
        let delete = [&["secret-delete"][..], &of].concat();
        let out = run(&h, &[&delete[..], &["--preflight"]].concat())
            .await
            .unwrap();
        assert_eq!(out["would"], "nothing", "{out}");
        assert!(h.calls_of(Method::KubeSecretDelete).is_empty());
        run(&h, &delete).await.unwrap();
        assert_eq!(h.calls_of(Method::KubeSecretDelete).len(), 1);
        let e = run(
            &h,
            &["secret-set", "web", "--name", "a", "--op-ref", "op://v/i/f"],
        )
        .await
        .unwrap_err();
        assert!(e.to_string().contains("1Password"), "{e}");
    }

    /// A project k3s runs is refused, one it does not or a node without k3s
    /// is not, and a k3s that cannot be asked is a warning.
    #[tokio::test]
    async fn compose_beside_k3s() {
        let (h, inv) = (lab(), inventory());
        let cfg = Config::with_state_root("/nonexistent");
        let of = |node: &str, project: &str| vec![(node.to_string(), project.to_string())];
        let e = refuse_beside_k3s(&h, &inv, &cfg, &of("box4", "web"))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("Deployment media/web"), "{e}");
        for ok in [of("box4", "other"), of("box5", "web")] {
            let w = refuse_beside_k3s(&h, &inv, &cfg, &ok).await.unwrap();
            assert!(w.is_empty(), "{w:?}");
        }
        h.on::<KubeList, _>(|_| {
            Err(hlctrl_core::priv_client::proto::HelperError::new(
                hlctrl_core::priv_client::proto::ErrorKind::Unavailable,
                "k3s is down",
            ))
        });
        let w = refuse_beside_k3s(&h, &inv, &cfg, &of("box4", "web"))
            .await
            .unwrap();
        assert!(w[0].contains("k3s is down"), "{w:?}");
    }
}
