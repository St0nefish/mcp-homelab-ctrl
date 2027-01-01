//! Refusal hints: for a policy refusal, the one-sentence fix and the
//! `homelab_usage` section (`docs/service-usage.md` in `hlctrl-core`) that explains it.
//!
//! A hint is keyed on the refusal's structured rule id — a `denied` error's
//! `data.rule`, a `bind_denied` violation's `rule` — never on its message.
//! A rule this module does not know has no hint: an unknown rule is left to
//! its message rather than given a guess. [`hints_for`] collects them for an
//! error; [`crate::error::envelope`] adds them to the error body as `hints`
//! with [`POLICY_NOTE`] once beside them, and the CLI prints the same. A
//! tenant's content refusal that carries `data.allowance`
//! ([`crate::consulted`]) gets one more hint after its rules', rule
//! `allowance` ([`ALLOWANCE_TEXT`]).

use serde::Serialize;
use serde_json::Value;

use crate::HlError;
use hlctrl_priv::floor::FloorRule;
use hlctrl_priv::proto::docker_ops::{BindRule, FixedBindRule};
use hlctrl_priv::proto::error::ErrorKind;

/// Said once per error that carries hints, never per hint.
pub const POLICY_NOTE: &str = "This is a policy refusal, not a tool fault: apply each hint, then \
     retry once; do not try another route to the same path.";

/// The kind of refusal a rule id belongs to. The two namespaces overlap
/// (`symlink`) with different fixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// A `bind_denied` violation: a compose host path the bind policy refused.
    BindDenied,
    /// A `denied` error: the path guard or a floor refused a target.
    Denied,
}

/// The fix for one rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Hint {
    /// A section slug of the embedded service-usage document.
    pub usage_section: &'static str,
    /// One imperative sentence.
    pub text: &'static str,
}

/// A hint with the rule it was found for, as the error body carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleHint {
    pub rule: String,
    pub usage_section: &'static str,
    pub text: &'static str,
}

const fn h(usage_section: &'static str, text: &'static str) -> Option<Hint> {
    Some(Hint {
        usage_section,
        text,
    })
}

/// The hint for `rule` of a `refusal`, or `None` when the rule has none.
pub fn hint(refusal: Refusal, rule: &str) -> Option<Hint> {
    match refusal {
        Refusal::BindDenied => bind_hint(rule),
        Refusal::Denied => denied_hint(rule),
    }
}

/// The hint for a `bind_denied` violation of `rule` with its `lift`: as
/// [`hint`], except that `floor:secret_dir` says which placement was refused.
/// `floor` is a bind or build context that nothing admits (inside `secrets/`);
/// `allowance:secret_mounts` and `listed` are a mount of a parent holding
/// one.
pub fn bind_violation_hint(rule: &str, lift: Option<&str>) -> Option<Hint> {
    let found = hint(Refusal::BindDenied, rule)?;
    if BindRule::parse(rule) != Some(BindRule::Fixed(FixedBindRule::SecretDir)) {
        return Some(found);
    }
    match lift {
        Some("floor") => h(found.usage_section, SECRET_DIR_FLOOR_TEXT),
        Some("allowance:secret_mounts" | "listed") => {
            h(found.usage_section, SECRET_DIR_PARENT_TEXT)
        }
        _ => Some(found),
    }
}

const SECRET_DIR_FLOOR_TEXT: &str = "No grant admits this: deliver secrets with `secrets:`, \
     `configs:` or `env_file:`, and keep `secrets/` out of binds and build contexts.";

const SECRET_DIR_PARENT_TEXT: &str = "Mount a narrower path, or ask the owner for \
     `secret_mounts` beside the `binds` entry for this mount, on one grant rule.";

/// The hint of a `bind_denied` rule. Per role:
///
/// - An **admin** is refused only what no caller gets past (`invalid_path`,
///   `io`, `secrets_interpolation` from another project's `secrets/`, a
///   `network_mode: service:` chain that
///   names no service or loops): those hints say what to change, for every
///   caller.
/// - Every other rule refuses only a **tenant** (a grant token). Its hint
///   says how to stay inside the project, or names the grant allowance field
///   that would admit the item, which only the owner sets; a tenant's scope
///   is final.
fn bind_hint(rule: &str) -> Option<Hint> {
    use BindRule as B;
    use FixedBindRule as F;
    // Exhaustive, no wildcard: a new `BindRule` (or `FloorRule`) fails the
    // build here until it is given a hint or an explicit `None`.
    match BindRule::parse(rule)? {
        // Every caller.
        B::Fixed(F::InvalidPath) => h(
            "bind-mounts",
            "Write the source as an absolute or `./` path; an empty path or `~user` cannot be \
             resolved.",
        ),
        B::Fixed(F::SecretsInterpolation) => h(
            "secrets",
            "Interpolate only from a file directly in this project's `secrets/`: copy the \
             value there with `homelab_secret_copy`.",
        ),
        // Not a policy refusal: the helper failed to inspect the path.
        B::Fixed(F::Io) => None,
        // A tenant: inside the project, or the grant field that admits it.
        B::Fixed(F::ProjectDir) => h(
            "bind-mounts",
            "Mount a subdirectory of the project (`./data`), never the project directory or a \
             parent of it.",
        ),
        B::Fixed(F::ProjectFile) => h(
            "bind-mounts",
            "Mount the compose file or `.env` read-only (`:ro`), or a subdirectory that holds \
             only the service's data.",
        ),
        // Two placements share this rule; [`bind_violation_hint`] tells them
        // apart by `lift`. This text is true for both, for a violation that
        // carries none.
        B::Fixed(F::SecretDir) => h(
            "secrets",
            "Deliver secrets with `secrets:`, `configs:` or `env_file:`; no grant admits a \
             bind inside `secrets/`, and one of a parent needs `secret_mounts`.",
        ),
        B::Fixed(F::OtherProject) => h(
            "bind-mounts",
            "Mount only paths inside this project; another project's directory needs a grant \
             `binds` entry, which only the owner adds.",
        ),
        B::Fixed(F::ForeignSecret) => h(
            "secrets",
            "Deliver only from this project's own `secrets/` or an enclosing project's; copy \
             the secret there instead of naming a sibling's or another project's.",
        ),
        B::Fixed(F::ScanLimit) => h(
            "bind-mounts",
            "Mount a narrower path; this one is too large to prove free of `secrets/` unless \
             the grant's `binds` names it with `secret_mounts`.",
        ),
        B::Floor(FloorRule::DockerSystem) => h(
            "bind-mounts",
            "Do not mount Docker's own state; a read-only mount of its image or container state \
             needs `docker_state` in the grant's `bind_classes`.",
        ),
        B::Floor(FloorRule::RunSecrets) => h(
            "secrets",
            "Deliver the service's secrets with compose `secrets:`; no grant admits the host's \
             `/run/secrets`.",
        ),
        B::Fixed(F::Symlink) => h(
            "bind-mounts",
            "Name the real path; a path with a symlink in it is never checked through.",
        ),
        B::Fixed(F::NotRegularFile) => h(
            "secrets",
            "Point this entry at a regular file, not a directory or special file.",
        ),
        B::Fixed(F::Interpolated) => h(
            "env-and-interpolation",
            "Set this variable as a plain value in the project's own `.env`, or write the path \
             literally.",
        ),
        B::Fixed(F::OutsideProject) => h(
            "bind-mounts",
            "Keep `include:` and `extends:` files inside the project directory.",
        ),
        B::Fixed(F::WritableContainsMount) => h(
            "bind-mounts",
            "Mount sibling directories, not one writable directory holding another mount's \
             source, or make the outer mount `:ro`.",
        ),
        B::Fixed(F::WritableContainsComposeFile) => h(
            "bind-mounts",
            "Keep `include:`, `extends:`, `env_file:` and `label_file:` files out of every \
             writable mount, or make that mount `:ro`.",
        ),
        B::Fixed(F::RemoteInclude) => h(
            "bind-mounts",
            "Copy the remote compose file into the project and `include:` or `extends:` the \
             local copy.",
        ),
        B::Fixed(F::ContainerRef) => h(
            "bind-mounts",
            "Replace `volumes_from: container:<x>` with the service's own mounts.",
        ),
        B::Fixed(F::NotAllowed) => h(
            "bind-mounts",
            "Mount a path inside the project, or ask the owner to add this source to the \
             grant's `binds` (`devices` for a device).",
        ),
        B::Fixed(F::SocketProxyNotAllowed) => h(
            "bind-mounts",
            "No grant admits the docker socket: ask the admin to run \
             `homelab_compose_baseline_set` for this service or an approved `up`.",
        ),
        B::Fixed(F::SocketProxyWriteNotAllowed) => h(
            "bind-mounts",
            "Use the read tier; the socket still needs the admin to run \
             `homelab_compose_baseline_set` for this service or an approved `up`.",
        ),
        B::Fixed(F::CapPrivileged) => h(
            "capabilities",
            "Remove `privileged: true`, or ask the owner for `privileged` in this service's \
             grant allowance.",
        ),
        B::Fixed(F::CapAdd) => h(
            "capabilities",
            "Remove this `cap_add` entry, or ask the owner to name it in the grant's `cap_add`.",
        ),
        B::Fixed(F::CapHostNetwork) => h(
            "capabilities",
            "Remove `network_mode: host` and publish ports, or ask the owner for `host_network`; \
             a `service:` chain to no service is never admitted.",
        ),
        B::Fixed(F::CapHostNamespace) => h(
            "capabilities",
            "Remove the shared namespace setting, or ask the owner to list it in the grant's \
             `host_namespaces`.",
        ),
        B::Fixed(F::CapUnconfined) => h(
            "capabilities",
            "Remove the unconfined `security_opt`, or ask the owner to list it in the grant's \
             `security_opt`.",
        ),
        B::Fixed(F::CapDeviceCgroupRules) => h(
            "capabilities",
            "Remove `device_cgroup_rules`, or ask the owner to list the rule in the grant's \
             `device_cgroup_rules`.",
        ),
        B::Fixed(F::CapGpu) => h(
            "capabilities",
            "Remove the GPU or device request, or ask the owner for `gpu` in this service's \
             grant allowance.",
        ),
        B::Fixed(F::CapDevices) => h(
            "capabilities",
            "Remove this device, or ask the owner to list it in the grant's `devices`.",
        ),
        B::Fixed(F::CapGroupAdd) => h(
            "capabilities",
            "Remove this `group_add` entry, or ask the owner to list it in the grant's \
             `group_add`.",
        ),
        B::Fixed(F::CapAnnotations) => h(
            "capabilities",
            "Remove `annotations`, or ask the owner for `annotations` in this service's grant \
             allowance.",
        ),
        B::Fixed(F::CapLogging) => h(
            "capabilities",
            "Use logging driver json-file, local, journald or none with size, file, tag and \
             label options, or ask for the driver in `log_drivers`.",
        ),
        B::Fixed(F::CapOom) => h(
            "capabilities",
            "Remove the negative `oom_score_adj` or `oom_kill_disable`, or ask the owner for \
             `oom` in the grant.",
        ),
        B::Fixed(F::UnjudgedKey) => h(
            "capabilities",
            "Remove this compose key or value: the check does not judge it, so a grant cannot \
             admit it.",
        ),
        B::Fixed(F::VolumeDriver) => h(
            "bind-mounts",
            "Use a plain named volume or a bind mount, or ask the owner for `nfs` or `cifs` in \
             the grant's `volume_drivers`.",
        ),
        B::Fixed(F::OtherProjectVolume) => h(
            "bind-mounts",
            "Use a volume of this project, or ask the owner to list this one in the grant's \
             `volumes`.",
        ),
        B::Fixed(F::UnownedVolume) => h(
            "bind-mounts",
            "Let compose create the volume (drop `external` and `name`), or ask the owner to \
             list it in the grant's `volumes`.",
        ),
        B::Fixed(F::StaleContainer) => h(
            "compose-operations",
            "Run compose `up` for this service: its container was created from another config, \
             which `start` and `restart` would run unjudged.",
        ),
        B::Fixed(F::NetworkDriver) => h(
            "capabilities",
            "Use a plain bridge, or ask the owner for the driver in `network_drivers` (a \
             network this project defines) or the network in `networks` or `shared`.",
        ),
        B::Fixed(F::OtherProjectNetwork) => h(
            "capabilities",
            "Use a network of this project, or ask the owner to list this one in the grant's \
             `networks` or the server's `shared` set.",
        ),
        B::Fixed(F::UnownedNetwork) => h(
            "capabilities",
            "Let compose create the network (drop `external`), or ask the owner to list it in \
             the grant's `networks` or the `shared` set.",
        ),
        // Not bind rules: unreachable by construction, as `BindRule::parse`
        // yields only the bind floors (a `secrets/` refusal is
        // `F::SecretDir`, and a snapshot path is judged as any other).
        // Listed so the match stays wildcard-free.
        B::Floor(
            FloorRule::SecretDir
            | FloorRule::SecretName
            | FloorRule::SecretContent
            | FloorRule::SnapshotDir
            | FloorRule::PseudoFs
            | FloorRule::HelperIntegrity,
        ) => None,
    }
}

fn denied_hint(rule: &str) -> Option<Hint> {
    match rule {
        "secret_dir" => h(
            "secrets",
            "Manage secrets with `homelab_secret_set`, `homelab_secret_list` and \
             `homelab_secret_delete`; the file tools never read or remove `secrets/`.",
        ),
        "secret_name" => h(
            "secrets",
            "Leave credential stores to the service; the file tools cannot read, \
             overwrite or rename them.",
        ),
        "secret_content" => h(
            "secrets",
            "Leave private keys to the service; the file tools cannot read, overwrite or \
             rename a file holding one, and remove it only without a read token.",
        ),
        "snapshot_dir" => h(
            "limits",
            "Use the live path: a snapshot directory is never written, and only an admin \
             reads inside one; reach a snapshot with the snapshot and rollback tools.",
        ),
        "symlink" => h(
            "layout",
            "Name the symlink's target; the file tools never follow a symlink.",
        ),
        "unvalidated_compose" => h(
            "editing-files",
            "Write a compose file inside a compose project's directory; a path in no project \
             has nothing to validate it against.",
        ),
        "root_itself" => h(
            "editing-files",
            "Name a path inside the root; a grant only reads or lists a policy root itself.",
        ),
        "file_rule" => h(
            "editing-files",
            "Leave owner, group and mode off the write, or give the file rule's value exactly as \
             the rule spells it: the owner's `file_rules` set them for this path and a content \
             write cannot give others.",
        ),
        "redacted" => h(
            "secrets",
            "Edit a redacted file only with `homelab_file_edit` replacements that keep it valid \
             and leave masked values, their keys and aliases unchanged.",
        ),
        "scrubbed_file" => h(
            "secrets",
            "Keep the secret value out of the file: store it with `homelab_secret_set` and \
             deliver it with `homelab_secret_wire`.",
        ),
        "docker_system" => h(
            "principles",
            "Leave Docker's own state alone: it is never written, and only an admin reads it; \
             use the compose and docker tools instead.",
        ),
        "run_secrets" => h(
            "secrets",
            "Leave the host's `/run/secrets` alone; a project's secrets are in its `secrets/` \
             and set with `homelab_secret_set`.",
        ),
        "pseudo_fs" => h(
            "limits",
            "Leave `/proc`, `/sys` and `/dev` alone; the file tools never read or write them, \
             for any caller.",
        ),
        "helper_integrity" => h(
            "limits",
            "Leave the helper's binary, policy, state and units alone: the state repo and \
             `helper.update` change them, and no approval lifts this.",
        ),
        // Only a tenant (a grant token) is refused this.
        "abs_path" => h(
            "editing-files",
            "Address the file by its service or root; an absolute path outside them is the \
             owner's alone.",
        ),
        // Only a tenant (a grant token) is refused this: an admin is never
        // confined to projects.
        "tenant_scope" => h(
            "refusals",
            "Work only in the projects your grant names; another project needs a grant that \
             covers it, which only the owner issues.",
        ),
        // Only a tenant: an admin is asked instead.
        "runs_on_k3s" => h(
            "k3s",
            "k3s runs this service already: change it with the `homelab_k3s_*` tools if the \
             grant covers its namespace, or ask the owner.",
        ),
        // Only a tenant: an admin is asked instead.
        "runs_in_compose" => h(
            "k3s",
            "A compose project of this name runs on the node: have it stopped first, or ask \
             the owner.",
        ),
        "floor:host_path_link" => h(
            "k3s",
            "Write the directory the link leads to into the manifest: a link that others than \
             root can change could lead a pod anywhere.",
        ),
        "kube:read_by_privileged" => h(
            "k3s",
            "A pod that reaches the host reads this ConfigMap or Secret: ask the owner to \
             change it.",
        ),
        "kube:image_name" => h(
            "k3s",
            "Name the image `localhost/<project>/<service>:latest` in the compose file and the \
             manifest, or ask the owner to build it.",
        ),
        "kube:image_privileged" => h(
            "k3s",
            "A pod that reaches the host runs this image: ask the owner to build it, or for \
             `exec_privileged` on the `kube.build` rule.",
        ),
        "kube:image_shared" => h(
            "k3s",
            "Give the image a name of this project's own: the build would replace what others run.",
        ),
        "kube:writable_contains_mount" => h(
            "k3s",
            "Ask the owner to apply it: the pod can write above a host path that some pod mounts.",
        ),
        "kube:claim_deletion" => h(
            "k3s",
            "The StatefulSet deletes its claims with its pods: ask the owner, or set its \
             `persistentVolumeClaimRetentionPolicy` to `Retain` first.",
        ),
        "floor:host_path" => h(
            "k3s",
            "No caller may mount this path in a pod: mount a directory of the service's data.",
        ),
        // Only a tenant: an admin is asked about what a change newly reaches.
        r if r.starts_with("kube:") => h(
            "k3s",
            "Leave this out of the manifests, or ask the owner to apply it once: what runs \
             already stays usable.",
        ),
        "lifecycle:healthcheck_required" => h(
            "standards",
            "Give each scaffold service a `healthcheck` (a command or an argv array), or \
             `no_healthcheck` with the reason it has none.",
        ),
        "lifecycle:slug_taken" => h(
            "lifecycle",
            "Pick another slug: traefik does not declare that network, or another project \
             joins it.",
        ),
        "lifecycle:project_exists" | "lifecycle:dataset_not_empty" => h(
            "lifecycle",
            "Pick another project name: a create never adopts a directory or dataset it did not \
             make.",
        ),
        "lifecycle:file_differs" => h(
            "lifecycle",
            "Edit the existing file with the file tools; a create writes only a missing file.",
        ),
        "lifecycle:traefik_project" => h(
            "lifecycle",
            "Change the traefik project by hand; its routes are added or removed with \
             `homelab_project_route`.",
        ),
        "lifecycle:destroy_blocked" => h(
            "lifecycle",
            "Clear each blocker in `data.blockers`; a project teardown takes \
             `release_holds` and (operator) `accept_uninspected`; for a mount unit remove its \
             declaration.",
        ),
        crate::fs::btrfs_mutate::UNINSPECTED_RULE => h(
            "lifecycle",
            "Stop the process named in `data.blockers`: the node refuses a btrfs delete \
             while it runs, whatever is accepted.",
        ),
        "lifecycle:no_common_snapshot" => h(
            "lifecycle",
            "Let replication give source and replica a common snapshot, then run the rename \
             again.",
        ),
        "lifecycle:exists" => h(
            "lifecycle",
            "Pick another `to`: a rename never replaces a directory that exists.",
        ),
        "lifecycle:service_exists" => h(
            "lifecycle",
            "Pick another service name; change an existing service with the file tools \
             (`homelab_file_edit`), never by adding it again.",
        ),
        "lifecycle:data_exists" => h(
            "lifecycle",
            "Pick another data name: a create never adopts a directory holding files it did \
             not write; bind an existing one with `mounts`.",
        ),
        "lifecycle:unknown_network" => h(
            "lifecycle",
            "Declare the network in the call's `networks` (`external: true` for one made \
             outside the project), or join one the project declares.",
        ),
        "lifecycle:edit_by_hand" => h(
            "lifecycle",
            "Make the change with `homelab_file_edit`: the tool edits block-style files \
             without real anchors or aliases, tabs or several documents.",
        ),
        "lifecycle:last_service" => h(
            "lifecycle",
            "Take the whole project off the node with `homelab_project_teardown`: a service \
             removal never leaves a project with no service.",
        ),
        "lifecycle:service_has_dependents" => h(
            "lifecycle",
            "Remove the services in `data.dependents` first, or drop their `depends_on`, \
             `network_mode` or `volumes_from` with `homelab_file_edit`, then remove this one.",
        ),
        "lifecycle:plan_changed" => h(
            "lifecycle",
            "Run the preflight again (`preflight: true`), review the new plan, and apply it \
             with its `plan_digest`.",
        ),
        "lifecycle:tree_blocked" => h(
            "lifecycle",
            "Remove each entry in `data.blockers` by hand (a symlink, a hard-linked file, a \
             mount), then run the teardown again.",
        ),
        "block_paths" | "allow_paths" => h(
            "refusals",
            "Choose a path inside the project; the node policy that refused this one is changed \
             only by the human admin.",
        ),
        _ => None,
    }
}

/// The hints for `e`, in the order its rules appear, one per distinct rule
/// and text: a `denied` error's `rule`, or each `bind_denied` violation's (by
/// its `rule` and `lift`, [`bind_violation_hint`]). Empty for any other error
/// and for rules without a hint.
pub fn hints_for(e: &HlError) -> Vec<RuleHint> {
    let mut out = rule_hints(e);
    // A tenant's content refusal that says what its call consulted.
    let consulted = match e {
        HlError::Helper { error, .. } => error.data.contains_key(crate::consulted::DATA_KEY),
        HlError::Denied { data, .. } => data.contains_key(crate::consulted::DATA_KEY),
        _ => false,
    };
    if consulted {
        out.push(RuleHint {
            rule: crate::consulted::DATA_KEY.to_string(),
            usage_section: "refusals",
            text: ALLOWANCE_TEXT,
        });
    }
    out
}

/// The hint beside a tenant's content refusal that carries `data.allowance`.
pub const ALLOWANCE_TEXT: &str = "Read `data.allowance` for the grant entries consulted and \
     each violation's `lift`; only the owner widens a grant, and `listed` is a mismatch.";

/// [`hints_for`] without the consulted-allowance hint.
fn rule_hints(e: &HlError) -> Vec<RuleHint> {
    match e {
        // A tenant refused by the compose standards: one hint per rule of
        // its findings.
        HlError::Denied { data, .. }
            if data.get("rule").and_then(Value::as_str) == Some(crate::standards::REFUSAL_RULE) =>
        {
            crate::standards::refusal_rules(data)
                .into_iter()
                .map(|r| {
                    let h = standards_hint(r);
                    RuleHint {
                        rule: r.id().to_string(),
                        usage_section: h.usage_section,
                        text: h.text,
                    }
                })
                .collect()
        }
        HlError::Denied { data, .. } => data
            .get("rule")
            .and_then(Value::as_str)
            .into_iter()
            .filter_map(|r| with_rule(Refusal::Denied, r))
            .collect(),
        HlError::Helper { error, .. } if error.kind == ErrorKind::BindDenied => {
            let mut out: Vec<RuleHint> = Vec::new();
            let violations = error
                .data
                .get("violations")
                .and_then(Value::as_array)
                .into_iter()
                .flatten();
            for v in violations {
                let Some(rule) = v.get("rule").and_then(Value::as_str) else {
                    continue;
                };
                let lift = v.get("lift").and_then(Value::as_str);
                if let Some(h) = bind_violation_hint(rule, lift)
                    && out.iter().all(|o| o.rule != rule || o.text != h.text)
                {
                    out.push(RuleHint {
                        rule: rule.to_string(),
                        usage_section: h.usage_section,
                        text: h.text,
                    });
                }
            }
            out
        }
        HlError::Destroy(d) => d.helper_cause().map(rule_hints).unwrap_or_default(),
        // A node whose declared filesystem has no datasets (a project
        // create on a node without ZFS, a dataset tool on a `directory`
        // node).
        HlError::Unsupported {
            capability: crate::fs::capability::Capability::Datasets,
            ..
        } => vec![RuleHint {
            rule: "unsupported:datasets".to_string(),
            usage_section: "lifecycle",
            text: NO_DATASETS_TEXT,
        }],
        HlError::UnsupportedOperation { op, .. } if op == COMPOSE_BUILD_OP => vec![RuleHint {
            rule: COMPOSE_BUILD_OP.to_string(),
            usage_section: "compose-operations",
            text: OLD_HELPER_BUILD_TEXT,
        }],
        // A helper that predates self-update cannot be told to update itself.
        HlError::UnsupportedOperation { op, .. } if op == HELPER_UPDATE_OP => vec![RuleHint {
            rule: HELPER_UPDATE_OP.to_string(),
            usage_section: "refusals",
            text: PRE_UPDATE_HELPER_TEXT,
        }],
        // Any other op the node's helper does not serve: the helper is
        // older than this server, and updating it is the fix.
        HlError::UnsupportedOperation { op, .. } => vec![RuleHint {
            rule: op.clone(),
            usage_section: "refusals",
            text: OLD_HELPER_TEXT,
        }],
        _ => Vec::new(),
    }
}

const NO_DATASETS_TEXT: &str = "Use a node whose inventory `filesystem` has datasets (a \
     project create needs `zfs`), or make the directory with `homelab_file_write` (`kind: dir`).";

/// The op a helper that predates build options does not serve.
const COMPOSE_BUILD_OP: &str = "compose.build";

const OLD_HELPER_BUILD_TEXT: &str = "Update the node's helper with `homelab_helper_update` \
     (`hlctrl privileges --update`), then run the rebuild again.";

const OLD_HELPER_TEXT: &str = "Update the node's helper with `homelab_helper_update` \
     (`hlctrl privileges --update`), then retry.";

/// The op a helper that predates self-update does not serve.
const HELPER_UPDATE_OP: &str = "helper.update";

const PRE_UPDATE_HELPER_TEXT: &str = "This helper predates self-update: install the new helper by \
     hand (`packaging/ansible/update-binary.sh`), then retry.";

/// Said once beside the hints of an `unsupported_operation`: the node's
/// helper is older than this server, which is not a policy refusal.
pub const OLD_HELPER_NOTE: &str = "The node's helper is older than this server and does not \
     serve this operation; update it, then retry.";

/// The note that goes with the hints of `e`: [`OLD_HELPER_NOTE`] for an
/// `unsupported_operation`, [`POLICY_NOTE`] for a policy refusal.
pub fn note_for(e: &HlError) -> &'static str {
    match e {
        HlError::UnsupportedOperation { .. } => OLD_HELPER_NOTE,
        _ => POLICY_NOTE,
    }
}

/// The hint of a compose standards rule ([`crate::standards::Rule`]).
/// Exhaustive: a new rule fails the build here until it has one. Only a
/// tenant is refused a standards finding; the admin gets it as a warning,
/// with the same fix.
pub fn standards_hint(rule: crate::standards::Rule) -> Hint {
    use crate::standards::Rule as R;
    let text = match rule {
        R::PathsRelative => {
            "Write every path absolute: `${PROJECT_BASE_PATH}/...` for binds, secrets and build contexts, a literal absolute path for env_file, include and extends."
        }
        R::PathsBaseVar => {
            "Write a bind, secret or build-context source inside the project as `${PROJECT_BASE_PATH}/...`."
        }
        R::BasePathEnv => "Set `PROJECT_BASE_PATH=<project directory>` in the project's `.env`.",
        R::NetworkName => "Name every network `net-*`: `net-<project>` or `net-<purpose>`.",
        R::NetworkUnnamed => {
            "Declare the project's own network with `name: net-<project>`, so compose does not prefix it."
        }
        R::NetworkDefault => {
            "List each service's networks; no service relies on the implicit `default` network."
        }
        R::NetworkInternal => {
            "Declare the project's own networks `internal: true`; egress comes only from the egress networks."
        }
        R::EgressOwner => {
            "Declare an egress network `external: true`; only its configured owner project declares it."
        }
        R::GwPriority => {
            "Give the attachment the `gw_priority` its network expects (the network's label, \
             else -1 for a non-internal bridge), in the map form: `<network>:` then an \
             indented `gw_priority: <value>`; recreate the container for a drift finding."
        }
        R::GwPriorityLabel => {
            "Set the network's gw_priority label to an integer where the network is declared \
             (its owner project), then recreate the network."
        }
        R::RpLabel => {
            "Give every `traefik.enable=true` service the label `traefik.docker.network=net-rp-<slug>`."
        }
        R::RpJoin => {
            "Join the routed service to its `net-rp-<slug>` and declare that network `external: true`."
        }
        R::RpUnrouted => "Join `net-rp-*` only from services with `traefik.enable=true`.",
        R::RpSlug => "Keep a `net-rp-<slug>` slug to at most 16 characters.",
        R::NetTraefik => {
            "Do not add services to the legacy `net-traefik`; route through `net-rp-<slug>`."
        }
        R::ReservedNetwork => {
            "Declare `net-rp-*`, `net-socket-proxy` and `net-traefik` `external: true`; the traefik project owns them."
        }
        R::AddressRange => {
            "Pin subnets and addresses only inside the node's pinned range (never 172.x), or drop the pin."
        }
        R::AddressComment => {
            "Put a comment on each pinned subnet or address naming what depends on it."
        }
        R::SocketProxy => {
            "Run the socket proxy with the socket `:ro`, `read_only: true`, `cap_drop: [ALL]`, a non-root `user` and an `-allowfrom` argument."
        }
        R::ImageDigest => {
            "Never pin a digest: use `:latest`, or, for a key service such as a database, a major tag with a comment saying why (`image: postgres:16  # <why>`)."
        }
        R::ImagePin => {
            "Use `:latest`. Only a key service such as a database stays on a major tag, with a comment on the `image:` line saying why (`image: postgres:16  # <why>`); never a digest."
        }
        R::PortBind => {
            "Publish each port on the node's LAN address (`- \"<lan_ip>:8080:80\"`), or say on the line why it listens on every interface."
        }
        R::PortBindAddress => {
            "Bind the port to the node's LAN address (or loopback), or say on the line why it uses another one."
        }
        R::NoNewPrivileges => {
            "Add `security_opt: [no-new-privileges:true]`; `:false` needs a comment on its line saying why."
        }
        R::CapAddReason => {
            "Say on each `cap_add` line why the service needs it (`- NET_RAW # <why>`)."
        }
        R::CapAddDangerous => {
            "Drop SYS_ADMIN, NET_ADMIN or SYS_PTRACE where a narrower capability or a device will do."
        }
        R::Privileged => {
            "Drop `privileged: true` for the capabilities and devices the service needs; a tenant is refused it unless its baseline or grant holds it."
        }
        R::HealthcheckDisabled => {
            "Give the service a real check (health endpoint or subcommand, else a listen check, else process liveness; a scratch image needs the app's own health subcommand, else a standards exception from the owner; not a `type: image` probe mount, which breaks on the zfs graph driver); only a throwaway test endpoint opts out."
        }
        R::Healthcheck => {
            "Give the service its own `healthcheck:` with a `test` (an image's HEALTHCHECK does not count), or `healthcheck: {disable: true}` with a comment saying why."
        }
    };
    Hint {
        usage_section: "standards",
        text,
    }
}

fn with_rule(refusal: Refusal, rule: &str) -> Option<RuleHint> {
    hint(refusal, rule).map(|h| RuleHint {
        rule: rule.to_string(),
        usage_section: h.usage_section,
        text: h.text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `denied` rules with a hint: the floor ids, the guard's, and the
    /// controller's own (`redacted`).
    const DENIED_RULES: &[&str] = &[
        "abs_path",
        "secret_dir",
        "secret_name",
        "secret_content",
        "snapshot_dir",
        "symlink",
        "unvalidated_compose",
        "root_itself",
        "redacted",
        "scrubbed_file",
        "docker_system",
        "run_secrets",
        "block_paths",
        "allow_paths",
        "tenant_scope",
        "runs_on_k3s",
        "runs_in_compose",
        "floor:host_path_link",
        "kube:read_by_privileged",
        "kube:claim_deletion",
        "kube:image_shared",
        "kube:image_name",
        "kube:image_privileged",
        "kube:writable_contains_mount",
        "floor:host_path",
        "kube:host_network",
        "lifecycle:slug_taken",
        "lifecycle:project_exists",
        "lifecycle:dataset_not_empty",
        "lifecycle:file_differs",
        "lifecycle:traefik_project",
        "lifecycle:destroy_blocked",
        crate::fs::btrfs_mutate::UNINSPECTED_RULE,
        "lifecycle:no_common_snapshot",
        "lifecycle:healthcheck_required",
        "lifecycle:exists",
        "lifecycle:tree_blocked",
        "lifecycle:service_exists",
        "lifecycle:data_exists",
        "lifecycle:unknown_network",
        "lifecycle:edit_by_hand",
        "lifecycle:last_service",
        "lifecycle:service_has_dependents",
        "lifecycle:plan_changed",
    ];

    /// The rule is a service removal's too, which has neither flag: the hint
    /// names whose they are.
    #[test]
    fn the_destroy_blocked_hint_gives_its_flags_to_the_teardown() {
        let h = denied_hint("lifecycle:destroy_blocked").unwrap();
        assert!(
            h.text.contains("a project teardown takes `release_holds`"),
            "{}",
            h.text
        );
    }

    /// Every bind rule id the helper emits that has a hint: each
    /// [`BindRule`] but `io`, which is the helper failing to inspect the path.
    fn every_bind_rule() -> Vec<String> {
        let floors = FloorRule::ALL
            .iter()
            .filter(|r| hlctrl_priv::proto::docker_ops::is_bind_floor(**r))
            .map(|r| BindRule::Floor(*r));
        FixedBindRule::ALL
            .iter()
            .filter(|r| **r != FixedBindRule::Io)
            .map(|r| BindRule::Fixed(*r))
            .chain(floors)
            .map(|r| r.id())
            .collect()
    }

    #[test]
    fn every_bind_rule_the_helper_emits_has_a_hint() {
        for rule in every_bind_rule() {
            assert!(hint(Refusal::BindDenied, &rule).is_some(), "{rule}");
        }
        assert_eq!(hint(Refusal::BindDenied, FixedBindRule::Io.id()), None);
    }

    /// A rule that refuses only a tenant names a way to stay in the project
    /// or the grant allowance field that admits the item; the rules every
    /// caller shares do not send an admin to a grant.
    #[test]
    fn tenant_hints_name_the_grant_field_and_shared_ones_do_not() {
        for rule in ["invalid_path", "secrets_interpolation"] {
            let h = hint(Refusal::BindDenied, rule).unwrap();
            assert!(!h.text.contains("grant"), "{rule}: {}", h.text);
        }
        for (rule, field) in [
            ("not_allowed", "`binds`"),
            ("capability:privileged", "`privileged`"),
            ("capability:cap_add", "`cap_add`"),
            ("unowned_network", "`networks`"),
            ("other_project_volume", "`volumes`"),
            ("floor:docker_system", "`bind_classes`"),
            ("volume_driver", "`volume_drivers`"),
        ] {
            let h = hint(Refusal::BindDenied, rule).unwrap();
            assert!(h.text.contains(field), "{rule}: {}", h.text);
            assert!(!h.text.contains("node policy"), "{rule}: {}", h.text);
        }
    }

    /// The docker socket has no allowance field: a tenant is sent to the
    /// admin's baseline (`homelab_compose_baseline_set` or an approved `up`),
    /// never to a grant field.
    #[test]
    fn the_socket_hints_send_the_tenant_to_the_admins_baseline() {
        for rule in ["socket_proxy_not_allowed", "socket_proxy_write_not_allowed"] {
            let h = hint(Refusal::BindDenied, rule).unwrap();
            assert!(
                h.text.contains("homelab_compose_baseline_set"),
                "{rule}: {}",
                h.text
            );
            assert!(h.text.contains("admin"), "{rule}: {}", h.text);
            assert!(!h.text.contains("`socket_proxy"), "{rule}: {}", h.text);
        }
    }

    #[test]
    fn every_denied_floor_rule_has_a_hint() {
        for r in FloorRule::ALL {
            assert!(hint(Refusal::Denied, r.id()).is_some(), "{r}");
        }
        for rule in DENIED_RULES {
            assert!(hint(Refusal::Denied, rule).is_some(), "{rule}");
        }
    }

    #[test]
    fn every_usage_section_named_exists_and_texts_are_one_short_sentence() {
        let all = every_bind_rule()
            .into_iter()
            .map(|r| hint(Refusal::BindDenied, &r))
            .chain(DENIED_RULES.iter().map(|r| hint(Refusal::Denied, r)));
        let lifted = ["floor", "allowance:secret_mounts", "listed"]
            .into_iter()
            .map(|l| bind_violation_hint("floor:secret_dir", Some(l)));
        for h in all.chain(lifted).map(Option::unwrap) {
            let doc = crate::usage::usage(Some(h.usage_section)).expect(h.usage_section);
            assert_eq!(doc.section.as_deref(), Some(h.usage_section));
            assert!(h.text.len() <= 160, "{}", h.text);
            assert!(h.text.ends_with('.'), "{}", h.text);
            assert_eq!(h.text.matches(". ").count(), 0, "{}", h.text);
            assert!(!h.text.contains("tool fault"), "{}", h.text);
        }
    }

    /// `floor:secret_dir` covers a bind inside `secrets/` (`lift: floor`)
    /// and a mount of a parent of one (`allowance:secret_mounts`, or
    /// `listed`): the hint agrees with the `lift`, a refusal with both gets
    /// both, and one without a `lift` claims neither.
    #[test]
    fn the_secret_dir_hint_agrees_with_the_violations_lift() {
        let refusal = |lifts: &[Option<&str>]| {
            let violations: Vec<Value> = lifts
                .iter()
                .map(|l| serde_json::json!({"rule": "floor:secret_dir", "lift": l}))
                .collect();
            let e = HlError::Helper {
                node: "n".into(),
                error: Box::new(
                    hlctrl_priv::proto::HelperError::new(ErrorKind::BindDenied, "x")
                        .with("violations", Value::Array(violations)),
                ),
            };
            hints_for(&e)
                .into_iter()
                .map(|h| {
                    assert_eq!(h.rule, "floor:secret_dir");
                    h.text
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(refusal(&[Some("floor")]), [SECRET_DIR_FLOOR_TEXT]);
        assert!(!SECRET_DIR_FLOOR_TEXT.contains("secret_mounts"));
        for lift in ["allowance:secret_mounts", "listed"] {
            assert_eq!(refusal(&[Some(lift)]), [SECRET_DIR_PARENT_TEXT]);
        }
        assert!(SECRET_DIR_PARENT_TEXT.contains("`secret_mounts`"));
        assert!(SECRET_DIR_PARENT_TEXT.contains("`binds`"));
        assert_eq!(
            refusal(&[
                Some("floor"),
                Some("allowance:secret_mounts"),
                Some("floor"),
                Some("listed"),
            ]),
            [SECRET_DIR_FLOOR_TEXT, SECRET_DIR_PARENT_TEXT]
        );
        let unlifted = hint(Refusal::BindDenied, "floor:secret_dir").unwrap().text;
        assert_eq!(refusal(&[None]), [unlifted]);
        // Any other rule reads the same whatever its `lift`.
        assert_eq!(
            bind_violation_hint("not_allowed", Some("floor")),
            hint(Refusal::BindDenied, "not_allowed")
        );
    }

    #[test]
    fn unknown_rules_have_no_hint() {
        for rule in [
            "",
            "nope",
            "floor:",
            "floor:nope",
            "floor:snapshot_dir",
            "read_only_required",
            "read_only_required:gpu",
            "io",
        ] {
            assert_eq!(hint(Refusal::BindDenied, rule), None, "{rule:?}");
        }
        for rule in ["", "nope", "hard_block", "floor:secret_dir", "not_allowed"] {
            assert_eq!(hint(Refusal::Denied, rule), None, "{rule:?}");
        }
    }

    #[test]
    fn a_helper_without_compose_build_is_told_to_update() {
        let e = HlError::UnsupportedOperation {
            node: "box4".into(),
            op: "compose.build".into(),
        };
        let hints = hints_for(&e);
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].rule, "compose.build");
        assert!(hints[0].text.contains("homelab_helper_update"));
        assert!(hints[0].text.contains("hlctrl privileges --update"));
        assert!(hints[0].text.len() <= 160 && hints[0].text.ends_with('.'));
        assert!(crate::usage::usage(Some(hints[0].usage_section)).is_ok());
        let body = crate::error::envelope(&e);
        assert_eq!(body["error"], "unsupported_operation");
        assert_eq!(body["hints"][0]["rule"], "compose.build");
        assert_eq!(body["hints_note"], OLD_HELPER_NOTE);
        // Every other op the helper does not serve is told to update too.
        for op in [
            "compose.oneshot",
            "compose.job_start",
            "secret.generate",
            "secret.copy",
            "zfs.pools",
        ] {
            let other = HlError::UnsupportedOperation {
                node: "box4".into(),
                op: op.into(),
            };
            let hints = hints_for(&other);
            assert_eq!(hints.len(), 1, "{op}");
            assert_eq!(hints[0].rule, op);
            assert!(hints[0].text.contains("homelab_helper_update"), "{op}");
            assert!(hints[0].text.contains("hlctrl privileges --update"), "{op}");
            assert!(hints[0].text.len() <= 160 && hints[0].text.ends_with('.'));
            assert!(crate::usage::usage(Some(hints[0].usage_section)).is_ok());
            let body = crate::error::envelope(&other);
            assert_eq!(body["hints"][0]["rule"], op);
            assert_eq!(body["hints_note"], OLD_HELPER_NOTE);
        }
    }

    #[test]
    fn a_helper_without_self_update_is_not_told_to_update_itself() {
        let e = HlError::UnsupportedOperation {
            node: "box4".into(),
            op: "helper.update".into(),
        };
        let hints = hints_for(&e);
        assert_eq!(hints.len(), 1);
        assert_eq!(hints[0].rule, "helper.update");
        assert!(!hints[0].text.contains("homelab_helper_update"));
        assert!(!hints[0].text.contains("privileges --update"));
        assert!(hints[0].text.contains("update-binary.sh"));
        assert!(hints[0].text.len() <= 160 && hints[0].text.ends_with('.'));
        assert!(crate::usage::usage(Some(hints[0].usage_section)).is_ok());
    }

    /// A tenant's content refusal that carries `data.allowance` gets one more
    /// hint, after its rules', pointing at it; one short sentence.
    #[test]
    fn a_consulted_allowance_gets_its_hint_after_the_rules() {
        let mut e = crate::approval_gate::bind_denied(
            "box4",
            vec![hlctrl_priv::proto::docker_ops::BindViolation {
                service: Some("web".into()),
                kind: hlctrl_priv::proto::docker_ops::HostPathKind::VolumeBind,
                path: "/srv/media".into(),
                rule: "not_allowed".into(),
                item: None,
                written: None,
                detail: None,
                lift: Some("allowance:binds".into()),
            }],
        );
        assert_eq!(hints_for(&e).len(), 1);
        crate::consulted::annotate(
            &mut e,
            &crate::caller::CallerRole::Tenant(crate::caller::TenantAllowance::none()),
            "box4",
            "app",
        );
        let hints = hints_for(&e);
        let rules: Vec<&str> = hints.iter().map(|h| h.rule.as_str()).collect();
        assert_eq!(rules, ["not_allowed", "allowance"]);
        let h = &hints[1];
        assert_eq!(h.text, ALLOWANCE_TEXT);
        assert!(h.text.len() <= 160 && h.text.ends_with('.'), "{}", h.text);
        assert_eq!(h.text.matches(". ").count(), 0);
        assert!(crate::usage::usage(Some(h.usage_section)).is_ok());
    }

    #[test]
    fn other_errors_have_no_hints() {
        assert!(hints_for(&HlError::denied("no rule")).is_empty());
        assert!(hints_for(&HlError::not_found("x")).is_empty());
        let helper = HlError::Helper {
            node: "n".into(),
            error: Box::new(hlctrl_priv::proto::HelperError::new(
                ErrorKind::Conflict,
                "x",
            )),
        };
        assert!(hints_for(&helper).is_empty());
    }
}
