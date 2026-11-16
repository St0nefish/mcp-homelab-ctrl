//! The secret storage pattern: where a service's Docker secrets live, what is
//! never readable, listing, write-by-reference, and the drift lint.
//!
//! Secrets are separated from configuration by *location*: a secret is a
//! file under a service's secret directory, declared in compose under
//! top-level `secrets:` and delivered to the container at
//! `/run/secrets/<name>`. Two narrower floors sit beside it: credential stores
//! by name (`acme.json`, `.htpasswd`, PKCS#12), and private keys by content,
//! which the helper alone judges, since only it sees the bytes.
//!
//! `.env` is ordinary configuration and is readable. The drift lint exists to
//! keep it that way.
//!
//! A secret whose name ends `.env` is an *env file*: `KEY=value` lines a
//! compose `env_file:` loads, for services that cannot read
//! `/run/secrets/<name>`. It is as unreadable as any other secret; the
//! listing names its keys, and [`secret_set`] with a key replaces one key's
//! value at a time.

use crate::caller::CallerRole;
use hlctrl_priv::floor::FloorRule;
use hlctrl_priv::proto::fs_ops::{
    FileAttrs, FileAttrsParams, PathResolve, PathResolveParams, PathStat, PathStatParams,
    SecretCopy, SecretCopyParams, SecretDelete, SecretDeleteParams, SecretEnvKeys,
    SecretEnvKeysParams, SecretEnvSet, SecretEnvSetParams, SecretGenerate, SecretGenerateParams,
    SecretList, SecretListParams, SecretPutResult, SecretSet, SecretSetParams, SecretSlot,
};
use hlctrl_priv::proto::ops::Holder;
use hlctrl_priv::proto::role::{CallerKind, Role};
use hlctrl_priv::proto::stream::{Sha256Hex, StreamIn};
use hlctrl_priv::proto::types::{Expect, Kind, ProjectName, SecretName, Stat};
use hlctrl_priv::proto::{ErrorKind, HelperError};
use serde::Serialize;
use serde_json::{Value, json};

use crate::config::Config;
use crate::discovery::{resolve_target, which};
use crate::error::{HlError, Result};
use crate::files::apply::{WRITE_LOCK_WAIT_MS, differing};
use crate::files::attrs::{AttrRequest, AttrWarning, Group, Owner, ProtoAttrs};
use crate::files::model::{self, SecretEntry, SecretListResult, SecretSetResult, SecretSource};
use crate::files::snapshot::capture;
use crate::files::target::{
    ResolvedFile, check_path_in_secret_area, dir_selector, resolve_dir, resolve_matched,
};
use crate::fs::guard::Operation;
use crate::inventory::Inventory;
use crate::priv_client::{PrivSession, StreamBuffers};
use crate::resolver::OpRef;
use crate::resolver::op_cli::OpResolver;
use crate::resolver::transform::SecretTransform;
use crate::ssh::SshRunner;
use crate::types::ServiceMatch;
use crate::verify::PostState;

/// The directory, relative to a service's directory, holding its secrets:
/// the helper's own constant.
pub const SECRETS_DIR: &str = hlctrl_priv::floor::SECRETS_DIR;

/// Why `path` is refused because it reaches into a snapshot namespace
/// (`.zfs`, `.snapshots`, in any case), or `None`. A file reached through one
/// is a past copy of a live file at a different path, so every per-path rule
/// for the live file (a block, a redaction) misses it. The helper's own
/// component rule.
pub(crate) fn snapshot_path_denied(path: &str) -> Option<&'static str> {
    hlctrl_priv::floor::has_snapshot_component(path.split('/'))
        .then_some("inside a filesystem snapshot directory")
}

/// Why `path`, beneath the policy root at `root_path`, is refused by its
/// *path* for `op` by a `caller` of this kind — the floor rule (the helper's
/// own id for it) and the reason as text — or `None`.
///
/// This is the floor the controller applies to every op of every tool, and
/// to every entry a listing shows. It is the helper's own rule, by the
/// helper's own functions and its role table (`hlctrl_priv::floor::refuses`),
/// so the two cannot drift on case, depth or role: a `secrets` directory
/// below a project's top-level directory in a projects root (`projects`),
/// the names of `hlctrl_priv::floor::is_secret_file_name`, for every caller and op;
/// and snapshot directories, for every mutation and for a tenant's read. A
/// rule the caller is not bound by gives way to the next, so an admin's read
/// of a secret inside a snapshot is still `secret_dir`. The path guard
/// separately blocks `/run/secrets/**` and whatever the node's `fs_rules`
/// block.
///
/// A private key elsewhere (`secret_content`) is judged on its bytes, which
/// only the helper sees: `file.read` refuses it, `file.write` will not replace
/// it, `file.remove` takes it with `expect.any` only and `file.rename`
/// refuses to move it.
pub fn read_denied(
    root_path: &str,
    projects: bool,
    path: &str,
    op: Operation,
    caller: CallerKind,
) -> Option<(FloorRule, &'static str)> {
    if let Some(reason) = snapshot_path_denied(path)
        && hlctrl_priv::floor::refuses(FloorRule::SnapshotDir, op, caller)
    {
        return Some((FloorRule::SnapshotDir, reason));
    }
    if projects {
        let rel = path
            .strip_prefix(root_path.trim_end_matches('/'))
            .and_then(|r| r.strip_prefix('/'));
        if let Some(rel) = rel
            && hlctrl_priv::floor::in_secrets_dir(&rel.split('/').collect::<Vec<_>>())
        {
            return Some((FloorRule::SecretDir, "in a service secret directory"));
        }
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    hlctrl_priv::floor::is_secret_file_name(name)
        .then_some((FloorRule::SecretName, "well-known secret file"))
}

/// The secret directory for a service directory.
pub fn secrets_dir(service_dir: &str) -> String {
    format!("{service_dir}/{SECRETS_DIR}")
}

// ---------------------------------------------------------------------------
// Drift lint
// ---------------------------------------------------------------------------
//
// The separation above holds only while secrets stay out of `.env` and the
// other readable config files. The lint is what keeps it from rotting: it
// reports *keys whose values look like secrets*, so they can be moved into the
// secret directory.
//
// It reports key names and never values — a lint that printed the secret it
// found would defeat its own purpose. It is deliberately conservative about
// entropy and deliberately broad about names: a false positive costs a glance,
// a false negative leaves a credential readable.

/// Substrings that mark a key as naming a credential. Matched
/// case-insensitively against the key.
const SECRET_KEY_MARKERS: &[&str] = &[
    "PASSWORD",
    "PASSWD",
    "SECRET",
    "TOKEN",
    "APIKEY",
    "API_KEY",
    "CREDENTIAL",
    "PRIVATE_KEY",
    "_PW",
    "PASSPHRASE",
];

/// One key whose value looks like a secret. The value is never carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub key: String,
    pub rule: crate::files::model::LintRule,
}

/// Lint one file's content for secret-shaped values.
///
/// `path` decides how the content is read: `.env`-shaped files are scanned as
/// `KEY=VALUE` lines, YAML and JSON are walked as trees so nested keys are
/// covered. Anything else is scanned line-wise for `key: value` and `key=value`
/// pairs, which is a best effort rather than a parse.
pub fn lint_content(path: &str, content: &str) -> Vec<Finding> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let mut findings = Vec::new();

    if name == ".env" || name.starts_with(".env.") || name.ends_with(".env") {
        for (key, value) in parse_env(content) {
            push_finding(&mut findings, &key, &value);
        }
        return findings;
    }

    // YAML is a superset of JSON, so one parser covers both. A file that does
    // not parse is not an error here — the lint falls back to a line scan
    // rather than refusing to report anything.
    if let Ok(value) = hlctrl_priv::yaml::value(content) {
        walk_yaml(&value, &mut findings);
        if !findings.is_empty() {
            return findings;
        }
    }

    for (key, value) in parse_loose_pairs(content) {
        push_finding(&mut findings, &key, &value);
    }
    findings
}

fn push_finding(out: &mut Vec<Finding>, key: &str, value: &str) {
    use crate::files::model::LintRule;

    if key.is_empty() {
        return;
    }
    if key_names_a_secret(key) {
        out.push(Finding {
            key: key.to_string(),
            rule: LintRule::KeyName,
        });
    } else if value_looks_random(value) {
        out.push(Finding {
            key: key.to_string(),
            rule: LintRule::HighEntropy,
        });
    }
}

/// Whether a key's *name* says it holds a credential.
pub fn key_names_a_secret(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    SECRET_KEY_MARKERS.iter().any(|m| upper.contains(m))
}

/// Whether a value's shape says it is a credential: one definition, shared
/// with the helper's secret scrub.
pub use hlctrl_priv::secret_shape::value_looks_random;

/// `KEY=VALUE` lines, tolerating `export `, comments, blank lines, and
/// surrounding quotes on the value.
fn parse_env(content: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        out.push((key.trim().to_string(), unquote(value.trim()).to_string()));
    }
    out
}

/// A best-effort scan for `key: value` / `key = value` pairs in a file this
/// module cannot parse. Used only as a fallback.
fn parse_loose_pairs(content: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let split = line
            .split_once(": ")
            .or_else(|| line.split_once('='))
            .or_else(|| line.split_once(':'));
        if let Some((key, value)) = split {
            let key = key.trim().trim_start_matches('-').trim();
            out.push((key.to_string(), unquote(value.trim()).to_string()));
        }
    }
    out
}

fn unquote(value: &str) -> &str {
    let bytes = value.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

fn walk_yaml(value: &hlctrl_priv::yaml::Value, out: &mut Vec<Finding>) {
    match value {
        hlctrl_priv::yaml::Value::Mapping(map) => {
            for (k, v) in map {
                if let (Some(key), Some(scalar)) = (k.as_str(), scalar_text(v)) {
                    push_finding(out, key, &scalar);
                }
                walk_yaml(v, out);
            }
        }
        hlctrl_priv::yaml::Value::Sequence(items) => {
            for item in items {
                walk_yaml(item, out);
            }
        }
        _ => {}
    }
}

fn scalar_text(value: &hlctrl_priv::yaml::Value) -> Option<String> {
    match value {
        hlctrl_priv::yaml::Value::String(s) => Some(s.clone()),
        hlctrl_priv::yaml::Value::Number(n) => Some(n.to_string()),
        hlctrl_priv::yaml::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Listing and write-by-reference
// ---------------------------------------------------------------------------
//
// The node's helper owns the secret area (§8.1 of
// `docs/decisions/node-privileged-helper.md`): `secret.set` and
// `secret.env_set` write `<project dir>/secrets/<name>`, creating the
// directory (0700) when missing, and `secret.env_keys` reads an env file's
// key names. No secret byte is read back to the controller.

/// Validate a secret's name.
///
/// A name is one path component: it names a file inside the service's secret
/// directory and nothing else. Anything that could redirect the write
/// elsewhere — a separator, a traversal, a leading dash, a control character —
/// is refused rather than sanitized.
pub fn validate_secret_name(name: &str) -> Result<()> {
    let bad = name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.starts_with('-')
        || name.chars().any(|c| c.is_control());
    if bad {
        return Err(HlError::InvalidInput {
            message: format!("invalid secret name {name:?}: must be a single file name"),
        });
    }
    Ok(())
}

/// Whether `name` is a secret name both here and in the helper's form of it:
/// what [`secret_set`] checks before any node is asked, for a caller that
/// resolves the target itself before [`secret_set_matched`].
pub fn check_secret_name(name: &str) -> Result<()> {
    secret_name(name).map(|_| ())
}

/// [`validate_secret_name`], then the helper's own form of it.
fn secret_name(name: &str) -> Result<SecretName> {
    validate_secret_name(name)?;
    SecretName::parse(name).map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })
}

/// List the secrets a service has: names, kinds, sizes, attributes and value
/// lengths.
///
/// Never content, and never a hash or fingerprint: a hash of a low-entropy
/// secret is a guessing oracle. One `secret.list` call: the node's helper
/// reads each file only to tell its kind (an env file by name, a private key
/// by content) and, for an env file, its keys and their values' lengths. A
/// service with no secret directory lists as empty rather than failing,
/// since "none yet" is an ordinary state.
pub async fn secret_list(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    service: &str,
    node: Option<&str>,
) -> Result<SecretListResult> {
    let resolved = resolve_dir(runner, inv, cfg, caller, service, node, None).await?;
    list_secrets(runner, resolved).await
}

/// [`secret_list`] for a resolved service directory
/// ([`crate::files::target::resolve_dir_matched`]): the action half, so a
/// caller can authorize the resolved project before its secrets are listed.
pub async fn list_secrets(
    runner: &dyn SshRunner,
    resolved: ResolvedFile,
) -> Result<SecretListResult> {
    let dir = secrets_dir(&resolved.service_dir);

    // Enumerating names is not reading secrets, so this is `Enumerate`, and
    // it goes through the secret-area check: the guard and containment still
    // apply, the secret floor deliberately does not — this is one of the
    // callers entitled to look inside that directory at all.
    check_path_in_secret_area(
        resolved.guard(),
        &resolved.project_root,
        &dir,
        Operation::Enumerate,
        resolved.caller.kind(),
    )?;

    let client = runner.priv_client(&resolved.host, &resolved.user);
    let listed = client
        .call::<SecretList>(&SecretListParams {
            role: resolved.role(),
            project: resolved.project()?.clone(),
        })
        .await?
        .entries;

    let secrets: Vec<SecretEntry> = listed
        .into_iter()
        .map(|e| {
            let keys = e
                .keys
                .as_ref()
                .map(|ks| ks.iter().map(|k| k.key.clone()).collect());
            SecretEntry {
                name: e.name,
                exists: true,
                kind: e.kind,
                size: e.size,
                mtime: model::mtime_secs(e.mtime_ns),
                owner: e.owner.unwrap_or_else(|| e.uid.to_string()),
                group: e.group.unwrap_or_else(|| e.gid.to_string()),
                mode: model::mode_string(e.mode),
                value_len: e.value_len,
                keys,
                key_lengths: e.keys,
                keys_error: e.keys_error,
            }
        })
        .collect();

    Ok(SecretListResult {
        node: resolved.node,
        service: resolved.service,
        path: dir,
        secrets,
    })
}

/// A secret written by [`secret_set`].
#[derive(Debug)]
pub struct SecretWritten {
    /// What was written, as it is reported.
    pub result: SecretSetResult,
    /// The pre-write snapshot ids, or `None` when there was nothing to
    /// snapshot.
    pub snapshot: Option<Vec<String>>,
    /// Attribute steps after the write that failed: the secret is on the
    /// node, but these attributes are not what they should be.
    pub warnings: Vec<AttrWarning>,
    /// What the write left that the caller must know about
    /// (`no_snapshot_backend` on a node that takes no snapshot).
    pub change_warnings: Vec<crate::files::remove::ChangeWarning>,
}

impl SecretWritten {
    /// The changelog subject of the write: the secret's path, with `(key K)`
    /// for one env-file key, and for a copy `from` the source's path (and
    /// key). Never the reference it came from nor the value.
    pub fn changelog_subject(&self) -> String {
        let at = |path: &str, key: Option<&str>| match key {
            Some(key) => format!("{path} (key {key})"),
            None => path.to_string(),
        };
        let dest = at(&self.result.path, self.result.key.as_deref());
        match &self.result.from {
            Some(src) => format!("{dest} from {}", at(&src.path, src.key.as_deref())),
            None => dest,
        }
    }

    /// The response of `secret.set`, `secret.generate` and `secret.copy`,
    /// for the MCP tool and the CLI alike: the result, `attr_warnings`,
    /// `snapshot` and the `changelog` outcome.
    pub fn to_value(&self, changelog: serde_json::Value) -> serde_json::Value {
        let mut value =
            serde_json::to_value(&self.result).unwrap_or_else(|_| serde_json::json!({}));
        value["attr_warnings"] = crate::files::change::attr_warnings_value(&self.warnings);
        value["snapshot"] = serde_json::json!(self.snapshot);
        if !self.change_warnings.is_empty() {
            value["warnings"] = serde_json::json!(self.change_warnings);
        }
        value["changelog"] = changelog;
        value
    }
}

/// Write a secret from an `op://` reference, without the plaintext passing
/// through the caller.
///
/// The caller supplies a *pointer*; the server resolves it with its own
/// 1Password service account ([`crate::resolver::op_cli`]), applies
/// `transform`, and streams the result to the node's helper. The value is
/// never returned, logged, or placed in an error.
///
/// The sequence is §9.6 of `docs/decisions/node-privileged-helper.md`: the
/// reference is resolved first, outside any lock, so the lock is never held
/// across a 1Password round trip; then a session holding the project lock
/// takes the pre-write snapshot and writes (`secret.set`, or with `key`
/// `secret.env_set`). The caller writes the changelog after.
///
/// A whole secret is always mode `0400`: created so, and an existing one
/// replaced in place is set back to `0400` with `file.attrs` when it is not.
/// It is owned by the secret directory's owner and group unless
/// `owner`/`group` say otherwise; for an existing one those are applied with
/// `file.attrs` where they differ. An env file (`key`) is created `0600` and
/// otherwise keeps its mode.
///
/// With `key`, `name` must be an env file (ending `.env`) and only that key's
/// assignment is written, as `KEY='value'`: an existing assignment is
/// replaced in place, an absent one appended, an absent file created. The
/// helper refuses a file it cannot edit that way (`invalid_input`); an
/// existing file is checked for a repeated key before the reference is
/// resolved, so an approval prompt is not spent on a write that was going to
/// fail.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a bad name/key pairing or value; the
/// resolver's errors; [`HlError::Locked`]; a failed snapshot; the helper's
/// refusals. A [`HlError::StaleRead`] carries no digest (`withheld`).
pub async fn secret_set(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    service: &str,
    node: Option<&str>,
    req: SecretWrite<'_>,
) -> Result<SecretWritten> {
    validate_secret_set_target(req.name, req.key)?;
    secret_name(req.name)?;
    let matched = resolve_target(which(runner, inv, cfg, service, node).await?.matches, node)?;
    secret_set_matched(runner, inv, cfg, caller, matched, req).await
}

/// What [`secret_set`] writes, and from where.
#[derive(Debug)]
pub struct SecretWrite<'a> {
    /// The secret file's name, inside the project's `secrets/`.
    pub name: &'a str,
    /// With an env file `name`, the one key to set.
    pub key: Option<&'a EnvKey>,
    pub op_ref: &'a OpRef,
    pub resolver: &'a OpResolver,
    pub transform: SecretTransform,
    pub owner: Option<&'a Owner>,
    pub group: Option<&'a Group>,
    /// Who holds the project lock while the secret is written.
    pub holder: Holder,
}

/// [`secret_set`] from the discovered container on: `matched` is what
/// [`resolve_target`] chose, so a caller can authorize the resolved project
/// before anything is resolved from 1Password or written.
pub async fn secret_set_matched(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    matched: ServiceMatch,
    req: SecretWrite<'_>,
) -> Result<SecretWritten> {
    let SecretWrite {
        name,
        key,
        op_ref,
        resolver,
        transform,
        owner,
        group,
        holder,
    } = req;
    validate_secret_set_target(name, key)?;
    let name_wire = secret_name(name)?;
    let resolved = resolve_matched(
        runner,
        inv,
        cfg,
        caller,
        matched,
        &dir_selector(None),
        Operation::Enumerate,
        false,
    )
    .await?;
    let entry = inv
        .get(&resolved.node)
        .ok_or_else(|| HlError::UnknownNode {
            node: resolved.node.clone(),
        })?
        .clone();
    let request = AttrRequest {
        owner: owner.cloned(),
        group: group.cloned(),
        mode: key.is_none().then_some(SECRET_MODE),
    };
    let attrs = request.to_proto()?;

    let path = format!("{}/{name}", secrets_dir(&resolved.service_dir));
    check_path_in_secret_area(
        resolved.guard(),
        &resolved.project_root,
        &path,
        Operation::Mutate,
        resolved.caller.kind(),
    )?;
    let path_ref = resolved.policy.path_ref_str(&path)?;
    let client = runner.priv_client(&resolved.host, &resolved.user);

    // Whether the secret exists decides what the write carries: owner and
    // group apply at a create only. A missing `secrets/` is a missing secret.
    let exists = match client
        .call::<PathResolve>(&PathResolveParams {
            role: resolved.role(),
            path: path_ref.clone().into(),
        })
        .await
    {
        Ok(r) => r.exists,
        Err(HlError::NotFound { .. }) => false,
        Err(e) => return Err(e),
    };
    if let (Some(key), true) = (key, exists) {
        refuse_repeated_keys(&client, &resolved, &name_wire, &path, key).await?;
    }

    // Resolve only after the destination is settled, and before the lock.
    let value = transform.apply(resolver.fetch(op_ref).await?)?;
    if let Some(key) = key {
        check_env_value(key, value.expose())?;
    }

    let mut session = client
        .session(vec![resolved.project_lock()?], WRITE_LOCK_WAIT_MS, holder)
        .await?;
    let dir_ref = resolved.root_dir()?;
    let anchor = if exists {
        path_ref.clone()
    } else {
        dir_ref.clone()
    };
    let snapshot = capture(
        &mut session,
        &entry,
        resolved.caller.clone(),
        &resolved.policy,
        &resolved.service,
        &anchor,
        dir_ref,
    )
    .await?;

    let create = if exists {
        ProtoAttrs::default()
    } else {
        attrs.clone()
    };
    let after = match key {
        None => {
            set_whole(
                &mut session,
                &resolved.role(),
                resolved.project()?,
                &name_wire,
                exists,
                &create,
                value.expose().as_bytes(),
            )
            .await
        }
        Some(key) => {
            let mut input = value.expose().as_bytes();
            session
                .call_streaming::<SecretEnvSet>(
                    &SecretEnvSetParams {
                        role: resolved.role(),
                        project: resolved.project()?.clone(),
                        name: name_wire.clone(),
                        key: key.clone(),
                        value: StreamIn::for_bytes(value.expose().as_bytes()),
                        owner: create.owner.clone(),
                        group: create.group.clone(),
                    },
                    Some(&mut input),
                    &mut StreamBuffers::default(),
                )
                .await
                .map(|r| r.after)
        }
    }
    .map_err(withhold_digests)?;

    let mut warnings = Vec::new();
    if exists {
        let fix = differing(&attrs, &request, after.as_ref());
        if !fix.is_empty() {
            let names = crate::files::apply::fix_names(&fix);
            if let Err(error) = session
                .call::<FileAttrs>(&FileAttrsParams {
                    role: resolved.role(),
                    path: path_ref.into(),
                    owner: fix.owner,
                    group: fix.group,
                    mode: fix.mode,
                })
                .await
            {
                warnings.push(AttrWarning {
                    attrs: names,
                    error,
                });
            }
        }
    }
    drop(session);

    Ok(SecretWritten {
        result: SecretSetResult {
            node: resolved.node,
            service: resolved.service,
            name: name.to_string(),
            key: key.map(|k| k.as_str().to_string()),
            path,
            size: after.as_ref().map_or(0, |st| st.size),
            mtime: after.as_ref().map(|st| model::mtime_secs(st.mtime_ns)),
            created: None,
            replaced: None,
            from: None,
        },
        snapshot,
        warnings,
        change_warnings: crate::files::snapshot::no_snapshot_warning(&entry)
            .into_iter()
            .collect(),
    })
}

/// `secret.set` of a whole secret file under CAS. A new secret is created
/// (`expect: absent`). An existing one is replaced whole: the helper's
/// `stale_read` to `absent` names its current sha256, which is the CAS the
/// replacement presents — and goes no further than this function.
async fn set_whole(
    session: &mut PrivSession,
    role: &Role,
    project: &ProjectName,
    name: &SecretName,
    exists: bool,
    create: &ProtoAttrs,
    value: &[u8],
) -> Result<Option<Stat>> {
    let params = |expect: Expect, attrs: &ProtoAttrs| SecretSetParams {
        role: role.clone(),
        project: project.clone(),
        name: name.clone(),
        expect,
        owner: attrs.owner.clone(),
        group: attrs.group.clone(),
        mode: attrs.mode,
        content: StreamIn::for_bytes(value),
    };
    let mut input = value;
    let first = session
        .call_streaming::<SecretSet>(
            &params(Expect::Absent, create),
            Some(&mut input),
            &mut StreamBuffers::default(),
        )
        .await;
    let written = match first {
        Err(HlError::StaleRead { actual, .. }) if exists => {
            let current = Sha256Hex::parse(&actual).map_err(|_| HlError::StaleRead {
                message: "the secret changed while it was being replaced".to_string(),
                expected: WITHHELD_DIGEST.to_string(),
                actual: WITHHELD_DIGEST.to_string(),
            })?;
            let mut input = value;
            session
                .call_streaming::<SecretSet>(
                    &params(Expect::Sha256(current), &ProtoAttrs::default()),
                    Some(&mut input),
                    &mut StreamBuffers::default(),
                )
                .await?
        }
        other => other?,
    };
    Ok(written.after)
}

/// Refuse, before the 1Password round trip, an existing env file that
/// assigns a key more than once: the helper would refuse the splice.
async fn refuse_repeated_keys(
    client: &crate::priv_client::PrivClient,
    resolved: &ResolvedFile,
    name: &SecretName,
    path: &str,
    key: &EnvKey,
) -> Result<()> {
    let keys = client
        .call::<SecretEnvKeys>(&SecretEnvKeysParams {
            role: resolved.role(),
            project: resolved.project()?.clone(),
            name: name.clone(),
        })
        .await?
        .keys;
    let mut seen = std::collections::BTreeSet::new();
    if let Some(dup) = keys.iter().find(|k| !seen.insert(k.as_str())) {
        return Err(HlError::InvalidInput {
            message: format!(
                "cannot set {key} in {path}: the file assigns {dup} more than once; edit the \
                 file on the node"
            ),
        });
    }
    Ok(())
}

/// A [`HlError::StaleRead`] from a secret write carries the SHA-256 of the
/// secret as expected and as found. For a secret that digest is a guessing
/// oracle, so both are replaced by a fixed marker; every other error passes
/// unchanged.
fn withhold_digests(e: HlError) -> HlError {
    match e {
        HlError::StaleRead { message, .. } => HlError::StaleRead {
            message,
            expected: WITHHELD_DIGEST.to_string(),
            actual: WITHHELD_DIGEST.to_string(),
        },
        e => e,
    }
}

/// The mode of every whole secret file: readable by its owner only, the
/// owner being what lets the container read it through its bind mount.
const SECRET_MODE: crate::files::attrs::Mode = crate::files::attrs::Mode::from_bits(0o400);

/// What a withheld secret digest reads as.
const WITHHELD_DIGEST: &str = "withheld";

// ---------------------------------------------------------------------------
// Generate and copy: values that never leave the node
// ---------------------------------------------------------------------------
//
// `secret.generate` draws a random value inside the node's helper and
// `secret.copy` reads one project's secret and writes it to another's inside
// the helper (§11.5 of `docs/decisions/node-privileged-helper.md`). Neither
// value reaches the controller: the helper's results are stats, and no
// digest of either value is asked for or reported.

pub use hlctrl_priv::proto::fs_ops::{SecretAlphabet, SecretBytes};

/// One secret a generate or copy names: a whole secret file `name`, or with
/// `key` one key of the env file `name` (which must then end `.env`; a name
/// ending `.env` needs a key).
#[derive(Debug, Clone, Copy)]
pub struct SecretTarget<'a> {
    pub name: &'a str,
    pub key: Option<&'a EnvKey>,
}

impl SecretTarget<'_> {
    /// The name in the helper's form, after the checks [`secret_set`] makes
    /// before any node is asked ([`validate_secret_set_target`]).
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a bad name or name/key pairing.
    pub fn check(&self) -> Result<SecretName> {
        validate_secret_set_target(self.name, self.key)?;
        secret_name(self.name)
    }

    fn slot(&self, project: &ProjectName, name: SecretName) -> SecretSlot {
        SecretSlot {
            project: project.clone(),
            name,
            key: self.key.cloned(),
        }
    }
}

/// What [`secret_generate_matched`] writes.
#[derive(Debug)]
pub struct GenerateRequest<'a> {
    pub target: SecretTarget<'a>,
    /// Random bytes drawn by the helper.
    pub bytes: SecretBytes,
    /// How the bytes are written.
    pub alphabet: SecretAlphabet,
    /// Overwrite an existing value; otherwise one is `conflict`, reason
    /// `exists`.
    pub replace: bool,
    /// Who holds the project lock while the secret is written.
    pub holder: Holder,
}

/// What [`secret_copy_matched`] copies.
#[derive(Debug)]
pub struct CopyRequest<'a> {
    pub from: SecretTarget<'a>,
    /// Of the same shape as `from`: both whole files, or both env keys.
    pub to: SecretTarget<'a>,
    /// Overwrite an existing value; otherwise one is `conflict`, reason
    /// `exists`.
    pub replace: bool,
    /// Who holds the two project locks while the value is copied.
    pub holder: Holder,
}

/// The random byte count a request names, or the default (32) when it names
/// none.
///
/// # Errors
///
/// [`HlError::InvalidInput`] outside `16..=64`.
pub fn secret_bytes(n: Option<u32>) -> Result<SecretBytes> {
    n.map_or(Ok(SecretBytes::default()), |n| {
        SecretBytes::parse(n).map_err(|e| HlError::InvalidInput {
            message: e.to_string(),
        })
    })
}

/// A secret path resolved under a matched service: the project's directory,
/// the secret's path, checked as the secret area for `op`.
async fn resolve_secret(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    matched: ServiceMatch,
    name: &str,
    op: Operation,
) -> Result<(ResolvedFile, String)> {
    let resolved = resolve_matched(
        runner,
        inv,
        cfg,
        caller,
        matched,
        &dir_selector(None),
        Operation::Enumerate,
        false,
    )
    .await?;
    let path = format!("{}/{name}", secrets_dir(&resolved.service_dir));
    check_path_in_secret_area(
        resolved.guard(),
        &resolved.project_root,
        &path,
        op,
        resolved.caller.kind(),
    )?;
    Ok((resolved, path))
}

/// Refuse a copy whose two sides do not have the same shape, before any
/// node is asked.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a whole file paired with an env key.
pub fn check_copy_shape(from: &SecretTarget<'_>, to: &SecretTarget<'_>) -> Result<()> {
    if from.key.is_some() != to.key.is_some() {
        return Err(HlError::InvalidInput {
            message: "a copy needs two of the same shape: a whole secret file to a whole \
                      secret file, or an env-file key to an env-file key"
                .to_string(),
        });
    }
    Ok(())
}

/// Generate a random secret on the node: the helper draws `bytes` random
/// bytes, writes them in `alphabet` to the secret (a whole file, `0400`, or
/// one key of an env file, created `0600`), and returns stats only. The value
/// is never returned, logged, or placed in an error, and never reaches this
/// process.
///
/// As [`secret_set_matched`]: one session holding the project lock takes the
/// pre-write snapshot, then writes; an existing whole secret left at another
/// mode is set back to `0400` with `file.attrs`. The caller writes the
/// changelog after.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a bad name/key pairing; [`HlError::Locked`];
/// a failed snapshot; the helper's refusals (`conflict`, reason `exists`,
/// when the secret has a value and `replace` is false).
pub async fn secret_generate_matched(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    matched: ServiceMatch,
    req: GenerateRequest<'_>,
) -> Result<SecretWritten> {
    let GenerateRequest {
        target,
        bytes,
        alphabet,
        replace,
        holder,
    } = req;
    let name_wire = target.check()?;
    let (resolved, path) = resolve_secret(
        runner,
        inv,
        cfg,
        caller,
        matched,
        target.name,
        Operation::Mutate,
    )
    .await?;
    let entry = node_entry(inv, &resolved.node)?;
    let client = runner.priv_client(&resolved.host, &resolved.user);
    let path_ref = resolved.policy.path_ref_str(&path)?;
    let exists = secret_exists(&client, &resolved.role(), &path_ref).await?;
    let mut session = client
        .session(vec![resolved.project_lock()?], WRITE_LOCK_WAIT_MS, holder)
        .await?;
    let snapshot = pre_write_snapshot(&mut session, &entry, &resolved, &path_ref, exists).await?;
    let SecretSlot { project, name, key } = target.slot(resolved.project()?, name_wire);
    let put = session
        .call::<SecretGenerate>(&SecretGenerateParams {
            role: resolved.role(),
            project,
            name,
            key,
            bytes,
            alphabet,
            replace,
        })
        .await
        .map_err(withhold_digests)?;
    let warnings =
        restore_secret_mode(&mut session, &resolved.role(), target, &path_ref, &put).await;
    drop(session);
    Ok(written(
        &resolved, &entry, target, path, put, snapshot, warnings, None,
    ))
}

/// Copy a secret's value from one service's `secrets/` to another's on the
/// same node, entirely inside the node's helper (`secret.copy`): the value
/// is read and written there and never reaches this process. Whole file to
/// whole file (the bytes, verbatim), or env key to env key (the value as the
/// source file assigns it, written `KEY='value'`).
///
/// One session holds both project locks (the helper orders them), takes the
/// pre-write snapshot of the destination, then copies; an existing whole
/// destination left at another mode is set back to `0400`. The caller writes
/// the changelog after.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a bad name/key pairing, two sides of
/// different shapes, the same secret on both sides, or two services on
/// different nodes; [`HlError::Locked`]; a failed snapshot; the helper's
/// refusals (`not_found` for a missing source or key, `conflict` reason
/// `exists` for a destination with a value and `replace` false,
/// `invalid_input` for a source value an env file cannot hold verbatim).
pub async fn secret_copy_matched(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    from_matched: ServiceMatch,
    to_matched: ServiceMatch,
    req: CopyRequest<'_>,
) -> Result<SecretWritten> {
    let CopyRequest {
        from,
        to,
        replace,
        holder,
    } = req;
    let from_wire = from.check()?;
    let to_wire = to.check()?;
    check_copy_shape(&from, &to)?;
    if from_matched.node != to_matched.node {
        return Err(HlError::InvalidInput {
            message: format!(
                "a secret is copied within one node: {} is on {}, {} on {}",
                from_matched.project, from_matched.node, to_matched.project, to_matched.node
            ),
        });
    }
    let (src, src_path) = resolve_secret(
        runner,
        inv,
        cfg,
        caller.clone(),
        from_matched,
        from.name,
        Operation::Read,
    )
    .await?;
    let (dst, dst_path) = resolve_secret(
        runner,
        inv,
        cfg,
        caller,
        to_matched,
        to.name,
        Operation::Mutate,
    )
    .await?;
    if src.project == dst.project && from.name == to.name && from.key == to.key {
        return Err(HlError::InvalidInput {
            message: format!("{dst_path} is both the source and the destination"),
        });
    }
    let entry = node_entry(inv, &dst.node)?;
    let client = runner.priv_client(&dst.host, &dst.user);
    let path_ref = dst.policy.path_ref_str(&dst_path)?;
    // The copy reads one project and writes another: a tenant's role names
    // both ends.
    let role = dst
        .caller
        .role_for(src.project.iter().chain(dst.project.iter()));
    let exists = secret_exists(&client, &role, &path_ref).await?;
    let mut locks = vec![src.project_lock()?, dst.project_lock()?];
    locks.dedup_by(|a, b| a.name == b.name);
    let mut session = client.session(locks, WRITE_LOCK_WAIT_MS, holder).await?;
    let snapshot = pre_write_snapshot(&mut session, &entry, &dst, &path_ref, exists).await?;
    let put = session
        .call::<SecretCopy>(&SecretCopyParams {
            role: role.clone(),
            from: from.slot(src.project()?, from_wire),
            to: to.slot(dst.project()?, to_wire),
            replace,
        })
        .await
        .map_err(withhold_digests)?;
    let warnings = restore_secret_mode(&mut session, &role, to, &path_ref, &put).await;
    drop(session);
    let source = SecretSource {
        service: src.service.clone(),
        name: from.name.to_string(),
        key: from.key.map(|k| k.as_str().to_string()),
        path: src_path,
    };
    Ok(written(
        &dst,
        &entry,
        to,
        dst_path,
        put,
        snapshot,
        warnings,
        Some(source),
    ))
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

/// What [`secret_delete_matched`] removes: the whole secret file `name`, or
/// with `key` that one key's assignment from the env file `name`.
#[derive(Debug)]
pub struct DeleteRequest<'a> {
    pub name: &'a str,
    pub key: Option<&'a EnvKey>,
    /// Who holds the project lock while the secret is removed.
    pub holder: Holder,
}

/// A secret removed by [`secret_delete_matched`].
#[derive(Debug)]
pub struct SecretDeleted {
    pub result: model::SecretDeleteResult,
    /// The pre-delete snapshot ids, or `None` when the node takes none.
    pub snapshot: Option<Vec<String>>,
    /// `no_snapshot_backend` on a node that takes no snapshot.
    pub change_warnings: Vec<crate::files::remove::ChangeWarning>,
    /// What the node said when the whole-file delete listed the secret back:
    /// whether the file is still there. [`PostState::NotRead`] for a key
    /// delete, which reports [`key_present`](Self::key_present) instead. A
    /// file the node still has is never reported here: it is
    /// [`HlError::VerifyFailed`] instead.
    pub exists: PostState,
    /// What the node said when a key delete listed the secret back: whether
    /// the env file still sets the key. [`PostState::NotRead`] for a
    /// whole-file delete.
    pub key_present: PostState,
}

impl SecretDeleted {
    /// The changelog subject: the secret's path, with `(key K)` for one
    /// env-file key. Never a value.
    pub fn changelog_subject(&self) -> String {
        match &self.result.key {
            Some(key) => format!("{} (key {key})", self.result.path),
            None => self.result.path.clone(),
        }
    }

    /// The response of `secret.delete`, for the MCP tool and the CLI alike:
    /// the result, `snapshot`, any `warnings`, the read-back (`exists` for a
    /// whole-file delete, `key_present` for a key delete) and the `changelog`
    /// outcome.
    pub fn to_value(&self, changelog: serde_json::Value) -> serde_json::Value {
        let mut value =
            serde_json::to_value(&self.result).unwrap_or_else(|_| serde_json::json!({}));
        value["snapshot"] = serde_json::json!(self.snapshot);
        if !self.change_warnings.is_empty() {
            value["warnings"] = serde_json::json!(self.change_warnings);
        }
        if let Some(field) = self.exists.field() {
            value["exists"] = field;
        }
        if let Some(field) = self.key_present.field() {
            value["key_present"] = field;
        }
        value["changelog"] = changelog;
        value
    }
}

/// Refuse, before any node is asked, a delete whose name is not a secret
/// name or whose `key` names a file that is not an env file. A name ending
/// `.env` without a key deletes the whole file.
///
/// # Errors
///
/// [`HlError::InvalidInput`].
pub fn check_delete_target(name: &str, key: Option<&EnvKey>) -> Result<()> {
    secret_name(name)?;
    if key.is_some() && !is_env_secret_name(name) {
        return Err(HlError::InvalidInput {
            message: format!(
                "secret {name:?} is not an env file: deleting one key needs a name ending \
                 {ENV_FILE_SUFFIX:?}; without a key the whole file is deleted"
            ),
        });
    }
    Ok(())
}

/// The read-back after a secret delete: list the project's secrets again —
/// the same listing `homelab_secret_list` serves — and ask whether what the
/// delete was meant to take away is still there: the whole file, or that one
/// key of the env file.
///
/// A secret the node still has after a delete that reported success is
/// [`HlError::VerifyFailed`]: the caller must not act as though the value
/// were gone. A listing that failed, or one that could not read the env
/// file's keys, is not the delete's failure and leaves the read-back `null`.
/// The listing reads names and key names only; no value is read out.
async fn confirm_secret_gone(
    client: &crate::priv_client::PrivClient,
    resolved: &ResolvedFile,
    key: Option<&EnvKey>,
    deleted: &mut SecretDeleted,
) -> Result<()> {
    let name = deleted.result.name.clone();
    let path = deleted.result.path.clone();
    let listed = match client
        .call::<SecretList>(&SecretListParams {
            role: resolved.role(),
            project: resolved.project()?.clone(),
        })
        .await
    {
        Ok(list) => list,
        Err(_) => {
            match key {
                Some(_) => deleted.key_present = PostState::Unknown,
                None => deleted.exists = PostState::Unknown,
            }
            return Ok(());
        }
    };
    let entry = listed.entries.iter().find(|s| s.name == name);
    match key {
        None => {
            let there = entry.is_some();
            deleted.exists = PostState::There(there);
            if there {
                return Err(HlError::verify_failed(
                    "secret",
                    format!("{path} is still there after the delete reported success"),
                    &[("path", json!(path)), ("name", json!(name))],
                ));
            }
        }
        Some(key) => {
            let present = match entry {
                // The file is gone, so the key went with it.
                None => false,
                Some(entry) => match entry.keys.as_ref() {
                    // The file is there but its keys could not be read: the
                    // node did not answer whether the key survived.
                    None => {
                        deleted.key_present = PostState::Unknown;
                        return Ok(());
                    }
                    Some(keys) => keys.iter().any(|k| k.key == key.as_str()),
                },
            };
            deleted.key_present = PostState::There(present);
            if present {
                return Err(HlError::verify_failed(
                    "secret key",
                    format!("{path} still sets {key} after the delete reported success"),
                    &[
                        ("path", json!(path)),
                        ("name", json!(name)),
                        ("key", json!(key.as_str())),
                        ("key_present", json!(true)),
                    ],
                ));
            }
        }
    }
    Ok(())
}

/// Delete a secret on the node (`secret.delete`): the whole secret file, or
/// with `key` that one key's line of the env file, rewritten in place. No
/// value is read out, returned or logged.
///
/// The secret (and the key) must exist: that is checked before the lock, so
/// a delete of nothing takes no snapshot, and checked again by the helper
/// under it. Then one session holding the project lock takes the `pre-`
/// snapshot, anchored on the secret, and deletes. The project's secrets are
/// listed back afterwards, so the result says whether the file (or the key)
/// is really gone. The caller writes the changelog after.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a bad name or a key on a file that is not an
/// env file; [`HlError::NotFound`] for a missing secret or key;
/// [`HlError::Locked`]; a failed snapshot; the helper's refusals (a symlink,
/// a directory or a hardlinked file; an env file it cannot edit, such as one
/// assigning a key twice). A secret the listing still shows after the delete
/// is [`HlError::VerifyFailed`]; a listing that could not be read is not an
/// error and leaves the read-back `null`.
pub async fn secret_delete_matched(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    matched: ServiceMatch,
    req: DeleteRequest<'_>,
) -> Result<SecretDeleted> {
    let DeleteRequest { name, key, holder } = req;
    check_delete_target(name, key)?;
    let name_wire = secret_name(name)?;
    let (resolved, path) =
        resolve_secret(runner, inv, cfg, caller, matched, name, Operation::Mutate).await?;
    let entry = node_entry(inv, &resolved.node)?;
    let client = runner.priv_client(&resolved.host, &resolved.user);
    let path_ref = resolved.policy.path_ref_str(&path)?;
    let missing = |what: String| HlError::NotFound {
        message: what,
        data: Default::default(),
    };
    if !secret_exists(&client, &resolved.role(), &path_ref).await? {
        return Err(missing(format!("no secret {path}")));
    }
    if let Some(key) = key {
        let keys = client
            .call::<SecretEnvKeys>(&SecretEnvKeysParams {
                role: resolved.role(),
                project: resolved.project()?.clone(),
                name: name_wire.clone(),
            })
            .await?
            .keys;
        if !keys.iter().any(|k| k == key.as_str()) {
            return Err(missing(format!("{path} does not set {key}")));
        }
    }
    let mut session = client
        .session(vec![resolved.project_lock()?], WRITE_LOCK_WAIT_MS, holder)
        .await?;
    let snapshot = pre_write_snapshot(&mut session, &entry, &resolved, &path_ref, true).await?;
    let done = session
        .call::<SecretDelete>(&SecretDeleteParams {
            role: resolved.role(),
            project: resolved.project()?.clone(),
            name: name_wire,
            key: key.cloned(),
        })
        .await
        .map_err(withhold_digests)?;
    drop(session);
    let mut deleted = SecretDeleted {
        result: model::SecretDeleteResult {
            node: resolved.node.clone(),
            service: resolved.service.clone(),
            name: name.to_string(),
            key: key.map(|k| k.as_str().to_string()),
            path,
            size_before: done.before.as_ref().map_or(0, |st| st.size),
            size: done.after.as_ref().map(|st| st.size),
        },
        snapshot,
        change_warnings: crate::files::snapshot::no_snapshot_warning(&entry)
            .into_iter()
            .collect(),
        exists: PostState::default(),
        key_present: PostState::default(),
    };
    confirm_secret_gone(&client, &resolved, key, &mut deleted).await?;
    Ok(deleted)
}

/// Whether a [`secret_delete_preflight`] would remove anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretWould {
    /// The delete would take the file, or that one key of the env file.
    Remove,
    /// There is nothing to take: the secret is not on the node, or the env
    /// file does not set the key named.
    Nothing,
    /// The delete would refuse the path:
    /// [`SecretDeletePreflight::would_refuse`] says why.
    Refuse,
}

/// What deleting a secret would do, from the two reads the delete makes
/// before it takes the lock: `path.stat` on the secret file, and
/// `secret.env_keys` when the call names one key.
///
/// A preflight is a read. It opens no lock session, takes no snapshot, asks
/// the admin nothing and writes no changelog entry, so there is nothing to
/// undo. It carries no value and no value length: the file's path, kind and
/// byte size, and the *names* of the env file's keys — less than the delete's
/// own read-back reports, and nothing of what any of them holds.
///
/// A refusal the real call would answer with is in
/// [`would_refuse`](Self::would_refuse), in that refusal's own envelope, and
/// the preflight itself is `Ok`: a preflight reports, it does not fail for the
/// thing it is checking. What the real call refuses of the *call* stays an
/// error: a bad name or key (`invalid_input`), a service that resolves to no
/// project or to two, a grant outside its projects, a node that is down.
/// A secret that is not there is not a refusal either: the delete answers
/// `not_found`, and the preflight answers [`would: Nothing`](SecretWould::Nothing),
/// since the whole point of asking is whether there is anything to remove.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SecretDeletePreflight {
    /// The node the secret resolved to.
    pub node: String,
    /// The service the secret belongs to, as the node names it.
    pub service: String,
    /// The secret's file name, as the caller named it.
    pub name: String,
    /// The env-file key the call named, when it named one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// The secret's path on the node.
    pub path: String,
    /// Whether the secret file is on the node.
    pub exists: bool,
    /// What the stat found there; absent when nothing is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<Kind>,
    /// Its size in bytes; absent when nothing is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// The env file's key names, when the call named a key and the file's keys
    /// could be read. Names only: no value, and no length.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keys: Option<Vec<String>>,
    /// Whether the env file sets the key the call named; absent when no key was
    /// named, or the keys could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_present: Option<bool>,
    /// The keys this call would remove: the one named, when it is set. Absent
    /// for a whole-file delete, which takes the file and every key in it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keys_removed: Option<Vec<String>>,
    /// `remove`, `nothing` or `refuse`, as above.
    pub would: SecretWould,
    /// The refusal the real call would answer with, in its own envelope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub would_refuse: Option<Value>,
}

/// The delete's own `conflict` / `kind` for a secret that is not a regular
/// file, worded as the helper words it.
fn secret_wrong_kind(node: &str, found: Kind) -> HlError {
    HlError::Helper {
        node: node.to_string(),
        error: Box::new(
            HelperError::new(
                ErrorKind::Conflict,
                format!("the secret file is a {found:?}, not a regular file"),
            )
            .with("reason", "kind"),
        ),
    }
}

/// The delete's own `conflict` / `hardlinked` for a secret with another name.
fn secret_hardlinked(node: &str, nlink: u64) -> HlError {
    HlError::Helper {
        node: node.to_string(),
        error: Box::new(
            HelperError::new(
                ErrorKind::Conflict,
                format!("the file has {nlink} links; mutations need exactly one"),
            )
            .with("reason", "hardlinked"),
        ),
    }
}

/// The delete's own `denied` / `symlink`: it opens the name without following
/// a link, so a link is never what is unlinked or rewritten.
fn secret_symlink(path: &str) -> HlError {
    let mut data = crate::error::ErrorData::new();
    data.insert("rule".into(), "symlink".into());
    data.insert("target".into(), path.into());
    HlError::Denied {
        message: "a path component is a symlink".into(),
        data,
    }
}

/// `Ok(pre)` with `e` recorded as the refusal the real call would answer with,
/// when the helper (or the controller's own guard) judged the target; `Err(e)`
/// when it did not — a node that is down or a helper that died says nothing
/// about what the delete would have done.
fn secret_refused(pre: SecretDeletePreflight, e: HlError) -> Result<SecretDeletePreflight> {
    match crate::files::remove::removal_refusal(&e) {
        Some(body) => Ok(SecretDeletePreflight {
            would: SecretWould::Refuse,
            would_refuse: Some(body),
            ..pre
        }),
        None => Err(e),
    }
}

/// What [`secret_delete_matched`] would do to `name` (and, when given, to one
/// `key` of it): the same resolution and the same two reads the delete makes
/// before it locks, and none of the delete. No lock session is opened, nothing
/// is snapshotted, asked or logged, and no `secret.delete` is sent.
///
/// The refusals the helper makes from that stat are reported as
/// [`would_refuse`](SecretDeletePreflight::would_refuse), in the helper's own
/// envelopes and in its own order: a symlink, then a path that is not a
/// regular file, then a hardlinked one. What it can only learn under the lock
/// — that the file changed between its two stats — is not a preflight's to
/// guess at, so it is never reported.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a bad name, or a key on a name that is not an
/// env file; what the target resolution fails with; what the reads fail with
/// when the helper did not judge the target (a node that is down, a helper that
/// died).
pub async fn secret_delete_preflight(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    caller: CallerRole,
    matched: ServiceMatch,
    name: &str,
    key: Option<&EnvKey>,
) -> Result<SecretDeletePreflight> {
    check_delete_target(name, key)?;
    let name_wire = secret_name(name)?;
    let (resolved, path) =
        resolve_secret(runner, inv, cfg, caller, matched, name, Operation::Mutate).await?;
    let client = runner.priv_client(&resolved.host, &resolved.user);
    let path_ref = resolved.policy.path_ref_str(&path)?;
    let mut pre = SecretDeletePreflight {
        node: resolved.node.clone(),
        service: resolved.service.clone(),
        name: name.to_string(),
        key: key.map(|k| k.as_str().to_string()),
        path: path.clone(),
        exists: false,
        kind: None,
        size: None,
        keys: None,
        key_present: None,
        keys_removed: None,
        would: SecretWould::Nothing,
        would_refuse: None,
    };
    let st = match client
        .call::<PathStat>(&PathStatParams {
            role: resolved.role(),
            path: path_ref.into(),
        })
        .await
    {
        Ok(st) => st,
        // Nothing at the path. The delete answers `not_found`; the preflight
        // says there is nothing to do.
        Err(HlError::NotFound { .. }) => return Ok(pre),
        Err(e) => return secret_refused(pre, e),
    };
    pre.exists = true;
    pre.kind = Some(st.kind);
    pre.size = Some(st.size);
    match st.kind {
        Kind::Symlink => return secret_refused(pre, secret_symlink(&path)),
        Kind::File if st.nlink > 1 => {
            return secret_refused(pre, secret_hardlinked(&resolved.node, st.nlink));
        }
        Kind::File => {}
        found => return secret_refused(pre, secret_wrong_kind(&resolved.node, found)),
    }
    let Some(key) = key else {
        pre.would = SecretWould::Remove;
        return Ok(pre);
    };
    let keys = match client
        .call::<SecretEnvKeys>(&SecretEnvKeysParams {
            role: resolved.role(),
            project: resolved.project()?.clone(),
            name: name_wire,
        })
        .await
    {
        Ok(r) => r.keys,
        Err(e) => return secret_refused(pre, e),
    };
    let present = keys.iter().any(|k| k == key.as_str());
    pre.keys = Some(keys);
    pre.key_present = Some(present);
    pre.would = if present {
        pre.keys_removed = Some(vec![key.as_str().to_string()]);
        SecretWould::Remove
    } else {
        SecretWould::Nothing
    };
    Ok(pre)
}

fn node_entry(inv: &Inventory, node: &str) -> Result<crate::inventory::NodeEntry> {
    inv.get(node).cloned().ok_or_else(|| HlError::UnknownNode {
        node: node.to_string(),
    })
}

/// Whether the secret file exists; a missing `secrets/` is a missing secret.
async fn secret_exists(
    client: &crate::priv_client::PrivClient,
    role: &Role,
    path_ref: &hlctrl_priv::proto::types::PathRef,
) -> Result<bool> {
    match client
        .call::<PathResolve>(&PathResolveParams {
            role: role.clone(),
            path: path_ref.clone().into(),
        })
        .await
    {
        Ok(r) => Ok(r.exists),
        Err(HlError::NotFound { .. }) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The pre-write snapshot of the destination, anchored on the secret when it
/// exists and on the project directory otherwise.
async fn pre_write_snapshot(
    session: &mut PrivSession,
    entry: &crate::inventory::NodeEntry,
    resolved: &ResolvedFile,
    path_ref: &hlctrl_priv::proto::types::PathRef,
    exists: bool,
) -> Result<Option<Vec<String>>> {
    let dir_ref = resolved.root_dir()?;
    let anchor = if exists { path_ref } else { dir_ref };
    capture(
        session,
        entry,
        resolved.caller.clone(),
        &resolved.policy,
        &resolved.service,
        anchor,
        dir_ref,
    )
    .await
}

/// A whole secret replaced in place keeps its mode; set it back to `0400`
/// when it is not, as [`secret_set_matched`] does. A failure is a warning:
/// the value is written.
async fn restore_secret_mode(
    session: &mut PrivSession,
    role: &Role,
    target: SecretTarget<'_>,
    path_ref: &hlctrl_priv::proto::types::PathRef,
    put: &SecretPutResult,
) -> Vec<AttrWarning> {
    if target.key.is_some() || put.created {
        return Vec::new();
    }
    let request = AttrRequest {
        owner: None,
        group: None,
        mode: Some(SECRET_MODE),
    };
    let Ok(attrs) = request.to_proto() else {
        return Vec::new();
    };
    let fix = differing(&attrs, &request, put.after.as_ref());
    if fix.is_empty() {
        return Vec::new();
    }
    let names = crate::files::apply::fix_names(&fix);
    match session
        .call::<FileAttrs>(&FileAttrsParams {
            role: role.clone(),
            path: path_ref.clone().into(),
            owner: None,
            group: None,
            mode: fix.mode,
        })
        .await
    {
        Ok(_) => Vec::new(),
        Err(error) => vec![AttrWarning {
            attrs: names,
            error,
        }],
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "assembles one report from the parts each caller already holds"
)]
fn written(
    resolved: &ResolvedFile,
    entry: &crate::inventory::NodeEntry,
    target: SecretTarget<'_>,
    path: String,
    put: SecretPutResult,
    snapshot: Option<Vec<String>>,
    warnings: Vec<AttrWarning>,
    from: Option<SecretSource>,
) -> SecretWritten {
    SecretWritten {
        result: SecretSetResult {
            node: resolved.node.clone(),
            service: resolved.service.clone(),
            name: target.name.to_string(),
            key: target.key.map(|k| k.as_str().to_string()),
            path,
            size: put.after.as_ref().map_or(0, |st| st.size),
            mtime: put.after.as_ref().map(|st| model::mtime_secs(st.mtime_ns)),
            created: Some(put.created),
            replaced: Some(put.replaced),
            from,
        },
        snapshot,
        warnings,
        change_warnings: crate::files::snapshot::no_snapshot_warning(entry)
            .into_iter()
            .collect(),
    }
}

// ---------------------------------------------------------------------------
// Env files
// ---------------------------------------------------------------------------
//
// The parser and the splicer live in [`hlctrl_priv::env`], shared with the node
// helper, which is where an env secret is read and spliced. This module keeps
// the checks that refuse a request before the node is contacted.

pub use hlctrl_priv::env::{ENV_FILE_SUFFIX, EnvKey, EnvKeyError, EnvParseError, env_keys};

/// Whether secret `name` is an env file.
pub fn is_env_secret_name(name: &str) -> bool {
    hlctrl_priv::env::is_env_file_name(name)
}

impl From<EnvKeyError> for HlError {
    fn from(e: EnvKeyError) -> Self {
        HlError::InvalidInput {
            message: e.to_string(),
        }
    }
}

/// Validate a secret name that must be an env file: a valid secret name
/// ([`validate_secret_name`]) ending [`ENV_FILE_SUFFIX`].
///
/// # Errors
///
/// [`HlError::InvalidInput`] otherwise.
pub fn validate_env_secret_name(name: &str) -> Result<()> {
    validate_secret_name(name)?;
    if !is_env_secret_name(name) {
        return Err(HlError::InvalidInput {
            message: format!(
                "secret {name:?} is not an env file: setting a key needs a name ending \
                 {ENV_FILE_SUFFIX:?}"
            ),
        });
    }
    Ok(())
}

/// Validate the `name`/`key` pairing of a secret write: `key` needs an env
/// file name ([`validate_env_secret_name`]), and an env file name needs `key`,
/// because a `.env` secret file is changed one key at a time, never replaced
/// whole.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for either mismatch.
pub fn validate_secret_set_target(name: &str, key: Option<&EnvKey>) -> Result<()> {
    if key.is_some() {
        return validate_env_secret_name(name);
    }
    if is_env_secret_name(name) {
        return Err(HlError::InvalidInput {
            message: format!(
                "secret {name:?} is an env file: a {ENV_FILE_SUFFIX:?} secret file is changed \
                 one key at a time, so the `key` argument is required"
            ),
        });
    }
    Ok(())
}

/// Refuse a value that cannot be written as a single-quoted env value
/// ([`hlctrl_priv::env::check_env_value`]). The message never carries the
/// value.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for an empty value or one containing `'`, `\`,
/// NUL, CR or LF.
pub fn check_env_value(key: &EnvKey, value: &str) -> Result<()> {
    hlctrl_priv::env::check_env_value(key, value).map_err(|e| HlError::InvalidInput {
        message: e.to_string(),
    })
}

#[cfg(test)]
mod secret_op_tests {
    use super::*;

    #[test]
    fn a_plain_name_is_accepted() {
        validate_secret_name("postgres-password").expect("plain name");
        validate_secret_name("API_TOKEN").expect("underscored name");
        validate_secret_name("a.b.c").expect("dotted name");
    }

    #[test]
    fn a_separator_is_refused_so_the_write_cannot_leave_the_directory() {
        for name in ["../../etc/passwd", "sub/dir", "/abs"] {
            let err = validate_secret_name(name).expect_err("must refuse");
            assert!(
                matches!(err, HlError::InvalidInput { .. }),
                "{name}: {err:?}"
            );
        }
    }

    #[test]
    fn traversal_and_empty_names_are_refused() {
        for name in ["", ".", ".."] {
            assert!(
                validate_secret_name(name).is_err(),
                "{name:?} must be refused"
            );
        }
    }

    #[test]
    fn a_leading_dash_is_refused_so_it_cannot_be_read_as_a_flag() {
        assert!(validate_secret_name("-rf").is_err());
    }

    #[test]
    fn control_characters_are_refused() {
        assert!(validate_secret_name("tok\nen").is_err());
        assert!(validate_secret_name("tok\0en").is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "/pool1/docker/data";

    /// [`read_denied`] beneath the projects root [`ROOT`].
    fn denied(path: &str) -> Option<(FloorRule, &'static str)> {
        read_denied(ROOT, true, path, Operation::Read, CallerKind::Tenant)
    }

    #[test]
    fn secret_directory_is_denied_at_any_depth_below_the_project() {
        assert!(denied("/pool1/docker/data/authentik/secrets/pg-pass").is_some());
        assert!(denied("/pool1/docker/data/app/secrets/nested/token").is_some());
        assert!(denied("/pool1/docker/data/games/valheim/secrets/pw").is_some());
        // The top-level directory itself is not a secrets directory, and a
        // root that holds no projects has none: the helper's own rule.
        assert!(denied("/pool1/docker/data/secrets/x").is_none());
        assert!(
            read_denied(
                "/pool3",
                false,
                "/pool3/app/secrets/db",
                Operation::Read,
                CallerKind::Tenant,
            )
            .is_none()
        );
    }

    /// The controller's path floor is the helper's, by the helper's own
    /// functions: every case variant of a component or a name answers the
    /// same on both sides.
    #[test]
    fn case_variants_match_the_helper_floor() {
        use hlctrl_priv::floor::floor_for;
        use hlctrl_priv::path::NormPath;
        for rel in [
            "app/secrets/x",
            "app/SECRETS/x",
            "app/Secrets/nested/x",
            "app/conf/sEcReTs/x",
            "secrets/x",
            "app/ACME.JSON",
            "app/Acme.Json",
            "app/.HTPASSWD",
            "app/store.P12",
            "app/store.Pfx",
            "app/.ZFS/snapshot/s/x",
            "app/.Snapshots/1/x",
            "app/server.KEY",
            "app/ID_RSA",
            "app/id_ed25519.PUB",
            "app/fullchain.PEM",
            "app/compose.yaml",
        ] {
            let abs = format!("{ROOT}/{rel}");
            let comps: Vec<&str> = rel.split('/').collect();
            let helper = floor_for(&NormPath::parse(&abs).unwrap(), Some(&comps));
            let controller = denied(&abs).map(|(r, _)| r);
            assert_eq!(controller, helper, "{rel}");
        }
    }

    /// Each refusal names the helper's floor rule, so the controller's
    /// `denied` carries the same `rule` the helper's would.
    #[test]
    fn a_read_denial_names_its_floor_rule() {
        let rule = |p: &str| denied(p).map(|(r, _)| r);
        let d = "/pool1/docker/data/app";
        assert_eq!(rule(&format!("{d}/secrets/x")), Some(FloorRule::SecretDir));
        assert_eq!(
            rule(&format!("{d}/.zfs/snapshot/a/x")),
            Some(FloorRule::SnapshotDir)
        );
        assert_eq!(
            rule(&format!("{d}/secrets/.zfs")),
            Some(FloorRule::SnapshotDir)
        );
        for name in [
            "acme.json",
            ".htpasswd",
            "x.p12",
            "x.pfx",
            "tls.key",
            "x.ppk",
            "x.jks",
            "x.keystore",
            "id_ed25519",
        ] {
            assert_eq!(
                rule(&format!("{d}/{name}")),
                Some(FloorRule::SecretName),
                "{name}"
            );
        }
        for name in ["compose.yaml", "id_ed25519.pub", "fullchain.pem"] {
            assert_eq!(rule(&format!("{d}/{name}")), None, "{name}");
        }
    }

    #[test]
    fn snapshot_directories_are_denied_at_any_depth() {
        for p in [
            "/pool1/docker/data/authelia/.zfs/snapshot/pre-x/config/configuration.yml",
            "/pool1/docker/data/authelia/.zfs",
            "/pool1/docker/data/app/.ZFS/snapshot/s/compose.yaml",
            "/data/app/.snapshots/12/snapshot/config.yml",
            "/data/app/.snapshots",
        ] {
            assert!(denied(p).is_some(), "{p}");
        }
        // Only whole components: a file merely named like one is ordinary.
        assert!(denied("/pool1/docker/data/app/my.zfs").is_none());
        assert!(denied("/pool1/docker/data/app/.snapshots.yml").is_none());
    }

    #[test]
    fn ordinary_config_is_allowed() {
        assert!(denied("/pool1/docker/data/traefik/compose.yaml").is_none());
        assert!(denied("/pool1/docker/data/traefik/.env").is_none());
        assert!(denied("/pool1/docker/data/homepage/services.yaml").is_none());
    }

    #[test]
    fn well_known_secret_files_are_denied_outside_the_secret_dir() {
        // Traefik's ACME store holds private keys and lives beside the config.
        assert!(denied("/pool1/docker/data/traefik/acme.json").is_some());
        assert!(denied("/pool1/docker/data/app/.htpasswd").is_some());
    }

    /// Certificates and public keys are judged by content, in the helper;
    /// their names floor nothing here, so public material is reachable. Key
    /// formats no sniff reads are floored by name on both sides.
    #[test]
    fn key_and_certificate_names_are_left_to_the_content_floor() {
        for p in [
            "/pool1/docker/data/app/tls/fullchain.pem",
            "/pool1/docker/data/app/tls/server.crt",
            "/pool1/docker/data/app/ssh/id_ed25519.pub",
            "/pool1/docker/data/app/authorized.keys",
        ] {
            assert!(denied(p).is_none(), "{p}");
        }
        for p in [
            "/pool1/docker/data/app/tls/server.key",
            "/pool1/docker/data/app/ssh/id_ed25519",
        ] {
            assert!(denied(p).is_some(), "{p}");
        }
    }

    #[test]
    fn secrets_dir_is_built_from_the_service_directory() {
        assert_eq!(
            secrets_dir("/pool1/docker/data/authentik"),
            "/pool1/docker/data/authentik/secrets"
        );
    }

    // ---- drift lint --------------------------------------------------------

    use crate::files::model::LintRule;

    fn keys(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.key.as_str()).collect()
    }

    #[test]
    fn env_keys_named_like_credentials_are_flagged() {
        let env = "\
# comment
POSTGRES_PASSWORD=hunter2
export API_TOKEN=abc
APP_SECRET='x'
SMTP_PASSWD=y
PGPW=z
TZ=America/New_York
";
        let found = lint_content("/srv/app/.env", env);
        let k = keys(&found);
        assert!(k.contains(&"POSTGRES_PASSWORD"), "{k:?}");
        assert!(k.contains(&"API_TOKEN"), "{k:?}");
        assert!(k.contains(&"APP_SECRET"), "{k:?}");
        assert!(k.contains(&"SMTP_PASSWD"), "{k:?}");
        assert!(
            !k.contains(&"TZ"),
            "ordinary config must not be flagged: {k:?}"
        );
    }

    #[test]
    fn findings_never_carry_the_value() {
        let found = lint_content("/srv/app/.env", "POSTGRES_PASSWORD=hunter2\n");
        assert_eq!(found.len(), 1);
        let rendered = format!("{found:?}");
        assert!(
            !rendered.contains("hunter2"),
            "a finding must not carry the secret: {rendered}"
        );
    }

    #[test]
    fn high_entropy_value_is_flagged_even_with_an_innocent_key() {
        let env = "SESSION_SALT=kJ8fQ2xW9pZr4TvB6nYm3LcD7sHg5aEu\n";
        let found = lint_content("/srv/app/.env", env);
        assert_eq!(keys(&found), vec!["SESSION_SALT"]);
        assert_eq!(found[0].rule, LintRule::HighEntropy);
    }

    #[test]
    fn structural_values_are_not_mistaken_for_secrets() {
        let env = "\
DATABASE_URL=postgres://user@db.internal:5432/appdb
DATA_DIR=/pool1/docker/data/app/config
VERSION=1.24.7
DEBUG=false
GREETING=hello there everyone welcome
";
        let found = lint_content("/srv/app/.env", env);
        // DATABASE_URL is long and varied, but it is a URL; none of these are
        // credentials, and a lint that cried wolf here would be ignored.
        assert!(found.is_empty(), "false positives: {:?}", keys(&found));
    }

    #[test]
    fn short_opaque_values_are_not_flagged() {
        let found = lint_content("/srv/app/.env", "NODE_ID=a1b2c3d4\n");
        assert!(found.is_empty(), "{:?}", keys(&found));
    }

    #[test]
    fn nested_yaml_keys_are_walked() {
        let yaml = "\
http:
  routers:
    api:
      middlewares: [auth]
providers:
  docker:
    apiToken: s3cr3t
widgets:
  - weather:
      apiKey: 9f2b7c1d4e8a
";
        let found = lint_content("/srv/app/config.yaml", yaml);
        let k = keys(&found);
        assert!(k.contains(&"apiToken"), "{k:?}");
        assert!(k.contains(&"apiKey"), "{k:?}");
        assert!(!k.contains(&"middlewares"), "{k:?}");
    }

    #[test]
    fn unparseable_content_falls_back_to_a_line_scan() {
        // Deliberately invalid YAML: the lint must still report rather than
        // silently finding nothing.
        let broken = "this: is: not: valid: yaml\nadmin_password: hunter2\n";
        let found = lint_content("/srv/app/weird.conf", broken);
        assert!(
            keys(&found).contains(&"admin_password"),
            "{:?}",
            keys(&found)
        );
    }

    // ---- YAML characterization of the lint's walk ---------------------------

    #[test]
    fn yaml_number_and_bool_values_under_secret_names_are_flagged() {
        let yaml = "db_password: 12345\napi_token: true\nclient_secret: 1.5\nsecret_x: false\nport: 5432\nratio: 1.5\nenabled: true\n";
        let found = lint_content("/srv/app/c.yaml", yaml);
        assert_eq!(
            keys(&found),
            ["db_password", "api_token", "client_secret", "secret_x"]
        );
        assert!(found.iter().all(|f| f.rule == LintRule::KeyName));
    }

    #[test]
    fn yaml_scalars_that_are_not_strings_never_look_random() {
        // Digits and booleans are excluded from the entropy rule, so a number
        // or bool under an innocuous name is clean, however long.
        let yaml = "big: 12345678901234567890\nflag: true\nfloat: 3.14159265358979323846\nhex: 0xDEADBEEF\nnull_value:\ntilde: ~\n";
        let found = lint_content("/srv/app/c.yaml", yaml);
        assert!(found.is_empty(), "{:?}", keys(&found));
    }

    #[test]
    fn yaml_high_entropy_string_under_an_innocuous_name_is_flagged() {
        let yaml = "name: Zx9pQ2rT7vLm4Ks8Wn3Yb6Hd\nquoted: \"Zx9pQ2rT7vLm4Ks8Wn3Yb6He\"\nsingle: 'Zx9pQ2rT7vLm4Ks8Wn3Yb6Hf'\n";
        let found = lint_content("/srv/app/c.yaml", yaml);
        assert_eq!(keys(&found), ["name", "quoted", "single"]);
        assert!(found.iter().all(|f| f.rule == LintRule::HighEntropy));
    }

    #[test]
    fn yaml_block_scalar_values_are_read_whole() {
        let yaml = "key: |\n  Zx9pQ2rT7vLm4Ks8Wn3Yb6Hd\nother_token: >-\n  some words\n";
        let found = lint_content("/srv/app/c.yaml", yaml);
        // characterized: the literal block's trailing newline is whitespace in
        // the value, which the shape check trims: the entropy rule still fires.
        assert_eq!(keys(&found), ["key", "other_token"]);
    }

    #[test]
    fn yaml_secret_keys_in_lists_of_maps_and_json_are_found() {
        let yaml = "services:\n  - name: a\n    password: x\n  - - token: y\n";
        assert_eq!(
            keys(&lint_content("/srv/app/c.yaml", yaml)),
            ["password", "token"]
        );
        let json = "{\"a\": {\"password\": \"x\", \"list\": [{\"api_key\": 1}]}}";
        assert_eq!(
            keys(&lint_content("/srv/app/c.json", json)),
            ["password", "api_key"]
        );
    }

    #[test]
    fn yaml_non_string_keys_and_non_scalar_values_are_skipped_by_the_walk() {
        // characterized: an integer or boolean key is not a name, so the tree walk
        // finds nothing; a mapping under a secret name is not flagged by the walk
        // either. With no finding the line-wise fallback runs and reports `1`
        // (entropy) and `credentials` (name).
        let yaml = "1: Zx9pQ2rT7vLm4Ks8Wn3Yb6Hd\ntrue: x\ncredentials:\n  user: bob\n";
        let found = lint_content("/srv/app/c.yaml", yaml);
        assert_eq!(keys(&found), ["1", "credentials"]);
        // With a finding elsewhere, the walk's result stands alone.
        let found = lint_content("/srv/app/c.yaml", &format!("{yaml}password: x\n"));
        assert_eq!(keys(&found), ["password"]);
    }

    #[test]
    fn yaml_aliases_and_merge_keys_do_not_break_the_walk() {
        let yaml = "base: &b\n  password: x\nother:\n  <<: *b\n  name: y\n";
        let found = lint_content("/srv/app/c.yaml", yaml);
        assert!(keys(&found).contains(&"password"), "{:?}", keys(&found));
    }

    #[test]
    fn yaml_tagged_values_and_empty_documents_are_clean() {
        assert!(lint_content("/srv/app/c.yaml", "").is_empty());
        assert!(lint_content("/srv/app/c.yaml", "---\n").is_empty());
        assert!(lint_content("/srv/app/c.yaml", "# nothing\n").is_empty());
        // characterized: a tagged scalar is not a plain scalar to the tree walk, so
        // the walk finds nothing and the line-wise fallback reports the key.
        let found = lint_content("/srv/app/c.yaml", "password: !custom x\n");
        assert_eq!(keys(&found), ["password"]);
        assert!(found.iter().all(|f| f.rule == LintRule::KeyName));
    }

    #[test]
    fn yaml_duplicate_keys_fall_back_to_the_line_scan() {
        // characterized: a duplicate key is a parse error, so the lint reads the
        // file line by line instead and still reports both.
        let found = lint_content("/srv/app/c.yaml", "password: a\npassword: b\n");
        assert_eq!(keys(&found), ["password", "password"]);
    }

    #[test]
    fn key_marker_matching_is_case_insensitive() {
        assert!(key_names_a_secret("db_password"));
        assert!(key_names_a_secret("Api_Token"));
        assert!(key_names_a_secret("CLIENT_SECRET"));
        assert!(!key_names_a_secret("hostname"));
    }
}

#[cfg(test)]
mod env_file_tests {
    use super::*;
    use hlctrl_priv::env::parse_env_assignments;

    fn key(s: &str) -> EnvKey {
        EnvKey::parse(s).expect("valid key")
    }

    /// The splice the helper's `secret.env_set` performs, with the value
    /// check this module runs before the node is contacted.
    fn set(content: &str, k: &str, value: &str) -> Result<String> {
        let k = key(k);
        let slot =
            hlctrl_priv::env::locate_env_key(content, &k).map_err(|e| HlError::InvalidInput {
                message: format!("cannot set {k} in /srv/app/secrets/app.env: {e}"),
            })?;
        check_env_value(&k, value)?;
        Ok(hlctrl_priv::env::splice_env_value(
            content, &slot, &k, value,
        ))
    }

    fn refused(r: Result<impl std::fmt::Debug>) -> String {
        match r {
            Err(HlError::InvalidInput { message }) => message,
            other => panic!("expected invalid_input, got {other:?}"),
        }
    }

    // ---- EnvKey ------------------------------------------------------------

    #[test]
    fn env_key_accepts_variable_names() {
        for k in ["A", "_", "DB_PASSWORD", "_x9", "a1_B2"] {
            assert_eq!(EnvKey::parse(k).expect(k).as_str(), k);
        }
    }

    #[test]
    fn env_key_refuses_anything_else() {
        for k in [
            "", "9A", "A-B", "A.B", "A B", " A", "A ", "A=", "A*", "A?", "[A]", "A\n", "Ä", "-A",
            "$A",
        ] {
            assert!(
                matches!(
                    EnvKey::parse(k).map_err(HlError::from),
                    Err(HlError::InvalidInput { .. })
                ),
                "{k:?} must be refused"
            );
        }
    }

    #[test]
    fn env_secret_name_must_end_dot_env() {
        validate_env_secret_name("secrets.env").expect("env name");
        validate_env_secret_name("wiki.env").expect("env name");
        for n in [
            "db-password",
            "app.env.bak",
            "env",
            "../x.env",
            "a/b.env",
            "-x.env",
        ] {
            assert!(
                matches!(
                    validate_env_secret_name(n),
                    Err(HlError::InvalidInput { .. })
                ),
                "{n:?} must be refused"
            );
        }
    }

    #[test]
    fn secret_set_target_pairs_env_names_with_a_key() {
        let key = EnvKey::parse("DB_PASSWORD").unwrap();
        validate_secret_set_target("app.env", Some(&key)).expect("env name with key");
        validate_secret_set_target("db-password", None).expect("file secret without key");
        assert!(matches!(
            validate_secret_set_target("db-password", Some(&key)),
            Err(HlError::InvalidInput { .. })
        ));
        for n in ["app.env", ".env"] {
            let err = validate_secret_set_target(n, None).expect_err("env name needs a key");
            let HlError::InvalidInput { message } = err else {
                panic!("not invalid_input: {err:?}");
            };
            assert!(message.contains("`key`"), "{message}");
            assert!(message.contains("one key at a time"), "{message}");
        }
    }

    /// Core refuses an env name without `key` before any SSH call or
    /// 1Password fetch, so it cannot be misused to replace a `.env` whole.
    #[tokio::test]
    async fn secret_set_env_name_without_key_issues_no_ssh() {
        let mock = crate::ssh::MockSshRunner::new(vec![]);
        let inv = Inventory::from_str("nodes: {}\n").expect("inventory");
        let cfg = Config::with_state_root(std::path::Path::new("/nonexistent"));
        let op_ref = OpRef::parse("op://vault/item/field").unwrap();
        let resolver = OpResolver::new("token".to_string())
            .with_program(std::path::Path::new("/nonexistent/op"));
        let err = secret_set(
            &mock,
            &inv,
            &cfg,
            crate::caller::CallerRole::Admin,
            "myapp",
            Some("box4"),
            SecretWrite {
                name: "app.env",
                key: None,
                op_ref: &op_ref,
                resolver: &resolver,
                transform: SecretTransform::None,
                owner: None,
                group: None,
                holder: crate::files::apply::write_holder(
                    hlctrl_priv::proto::ops::HolderTool::Mcp,
                    "secret.set",
                    None,
                ),
            },
        )
        .await
        .expect_err("refused");
        assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
        assert!(mock.recorded_calls().is_empty());
        assert!(mock.recorded_stdin_calls().is_empty());
    }

    // ---- listing -----------------------------------------------------------

    #[test]
    fn keys_skip_comments_and_blanks_and_honour_export() {
        let env = "\
# a comment
   # an indented comment

export API_TOKEN=abc
  INDENTED=1
SPACED = x
DOTTED.KEY-1=z
export=literal-key-named-export
";
        assert_eq!(
            env_keys(env).unwrap(),
            ["API_TOKEN", "INDENTED", "SPACED", "DOTTED.KEY-1", "export"]
        );
        // The grammar is strict: `KEY: value` and free text are not
        // assignments, and a file holding either yields no keys at all.
        for junk in ["A=1\nCOLON: y\n", "A=1\nnot an assignment\n"] {
            assert!(env_keys(junk).is_err(), "{junk:?}");
        }
    }

    #[test]
    fn quoted_values_on_one_line_do_not_swallow_later_keys() {
        let env = "A='x # not a comment'\nB=\"y \\\" z\"\nC='it''s'\nD=\"a\\\\\"\nE=e\n";
        assert_eq!(env_keys(env).unwrap(), ["A", "B", "C", "D", "E"]);
    }

    #[test]
    fn multi_line_quoted_values_are_one_key() {
        let env = "\
PEM='-----BEGIN KEY-----
NOT_A_KEY=inside the value
-----END KEY-----'
JSON=\"{
  \\\"k\\\": \\\"v\\\",
  FAKE=1
}\"
AFTER=1
";
        assert_eq!(env_keys(env).unwrap(), ["PEM", "JSON", "AFTER"]);
    }

    #[test]
    fn an_unterminated_quote_is_an_error_naming_the_key_not_the_value() {
        let err = env_keys("A=1\nB='CANARY\nC=3\n").unwrap_err();
        assert_eq!(
            err,
            EnvParseError::UnterminatedQuote {
                key: "B".into(),
                line: 2
            }
        );
        assert!(!err.to_string().contains("CANARY"), "{err}");
    }

    #[test]
    fn crlf_and_stray_carriage_returns_are_data_not_line_endings() {
        // `a\r\r\n` is the value `a\r` and one CRLF: exactly one line ending
        // is stripped, so the second key is still found and the stray `\r`
        // stays in the first line.
        let env = "A=a\r\r\nB='b'\r\n";
        assert_eq!(env_keys(env).unwrap(), ["A", "B"]);
        let a = &parse_env_assignments(env).unwrap()[0];
        assert_eq!(&env[a.value_start..a.line_end], "a\r");
    }

    #[test]
    fn duplicate_keys_are_listed_once_per_assignment() {
        assert_eq!(env_keys("A=1\nB=2\nA=3\n").unwrap(), ["A", "B", "A"]);
    }

    #[test]
    fn an_empty_file_has_no_keys() {
        assert!(env_keys("").unwrap().is_empty());
        assert!(env_keys("\n\n# only a comment\n").unwrap().is_empty());
    }

    #[test]
    fn a_file_without_a_trailing_newline_lists_its_last_key() {
        assert_eq!(env_keys("A=1\nB=2").unwrap(), ["A", "B"]);
    }

    // ---- replace -----------------------------------------------------------

    #[test]
    fn replace_changes_only_the_target_value() {
        let env = "# header\nA=1\n\nexport TOKEN=old # trailing\n  B = 'two'\n";
        assert_eq!(
            set(env, "TOKEN", "n$ew").unwrap(),
            "# header\nA=1\n\nexport TOKEN='n$ew'\n  B = 'two'\n"
        );
    }

    #[test]
    fn replace_keeps_the_separator_spacing_and_crlf() {
        let env = "A=1\r\n  B =  \"old\"\r\nC=3\r\n";
        assert_eq!(set(env, "B", "v").unwrap(), "A=1\r\n  B ='v'\r\nC=3\r\n");
    }

    #[test]
    fn replace_of_a_line_with_a_stray_cr_keeps_its_line_ending() {
        assert_eq!(set("A=a\r\r\nB=b\n", "A", "v").unwrap(), "A='v'\r\nB=b\n");
    }

    #[test]
    fn replace_of_the_last_line_without_a_newline_adds_none() {
        assert_eq!(set("A=1\nB=2", "B", "v").unwrap(), "A=1\nB='v'");
    }

    #[test]
    fn an_absent_key_is_appended() {
        assert_eq!(set("A=1\n", "B", "v").unwrap(), "A=1\nB='v'\n");
    }

    #[test]
    fn append_adds_a_newline_to_a_file_lacking_one() {
        assert_eq!(set("A=1", "B", "v").unwrap(), "A=1\nB='v'\n");
    }

    #[test]
    fn append_follows_a_crlf_file() {
        assert_eq!(set("A=1\r\n", "B", "v").unwrap(), "A=1\r\nB='v'\r\n");
    }

    #[test]
    fn append_to_an_empty_or_absent_file_is_the_one_line() {
        assert_eq!(set("", "B", "v").unwrap(), "B='v'\n");
    }

    #[test]
    fn a_key_only_inside_a_multi_line_value_is_not_a_match() {
        let env = "PEM='x\nB=inside\n'\n";
        assert_eq!(set(env, "B", "v").unwrap(), "PEM='x\nB=inside\n'\nB='v'\n");
    }

    #[test]
    fn a_prefix_of_another_key_is_not_a_match() {
        assert_eq!(set("AB=1\n", "A", "v").unwrap(), "AB=1\nA='v'\n");
    }

    #[test]
    fn duplicate_keys_anywhere_are_refused() {
        let m = refused(set("A=1\nB=2\nA=3\n", "A", "v"));
        assert!(m.contains("more than once"), "{m}");
        let m = refused(set("A=1\nB=2\nA=3\n", "B", "v"));
        assert!(m.contains("assigns A more than once"), "{m}");
    }

    #[test]
    fn an_unterminated_quote_is_refused() {
        refused(set("A='open\nB=2\n", "B", "v"));
    }

    #[test]
    fn a_multi_line_target_is_refused() {
        let m = refused(set("A='l1\nl2'\nB=2\n", "A", "v"));
        assert!(m.contains("spans several lines"), "{m}");
    }

    #[test]
    fn a_colon_syntax_target_is_refused() {
        refused(set("A: 1\n", "A", "v"));
    }

    #[test]
    fn values_a_single_quote_cannot_hold_are_refused_without_echoing_them() {
        for v in [
            "",
            "CANARY'x",
            "CANARY\\x",
            "CANARY\0x",
            "CANARY\rx",
            "CANARY\nx",
        ] {
            let m = refused(set("A=1\n", "A", v));
            assert!(!m.contains("CANARY"), "{m}");
        }
    }

    #[test]
    fn dollar_and_hash_and_spaces_are_written_literally() {
        assert_eq!(
            set("", "H", "$argon2id$v=19$m=65536 #x").unwrap(),
            "H='$argon2id$v=19$m=65536 #x'\n"
        );
    }

    #[test]
    fn a_refusal_names_the_file_and_key_but_no_content() {
        let m = refused(set("A='CANARY\nA=2\n", "A", "v"));
        assert!(m.contains("/srv/app/secrets/app.env"), "{m}");
        assert!(!m.contains("CANARY"), "{m}");
    }

    #[test]
    fn withheld_digests_replace_every_stale_digest() {
        let stale = HlError::StaleRead {
            message: "changed".into(),
            expected: crate::files::model::content_hash("A=1\n"),
            actual: crate::files::model::content_hash("A=2\n"),
        };
        match withhold_digests(stale) {
            HlError::StaleRead {
                expected, actual, ..
            } => {
                assert_eq!(expected, WITHHELD_DIGEST);
                assert_eq!(actual, WITHHELD_DIGEST);
            }
            e => panic!("{e:?}"),
        }
        let other = withhold_digests(HlError::Locked {
            holders: Vec::new(),
            data: Default::default(),
            message: "held".into(),
        });
        assert!(matches!(other, HlError::Locked { .. }));
    }
}

/// `secret_list` and `secret_set` against the helper's real secret ops, over
/// a tempdir.
#[cfg(test)]
mod helper_tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::files::model::SecretKind;
    use crate::files::target::FileSelector;
    use crate::files::testing::{self, APPS, fixture};
    use crate::priv_client::testing::{FakeHelper, RuntimeFixture};
    use hlctrl_priv::proto::ops::HolderTool;

    fn fx(layout: impl FnOnce(&std::path::Path)) -> Option<RuntimeFixture> {
        fixture(layout)
    }

    fn secrets(t: &std::path::Path) -> std::path::PathBuf {
        t.join(APPS).join("myapp/secrets")
    }

    fn resolver(dir: &std::path::Path, value: Option<&str>) -> OpResolver {
        crate::resolver::test_stub::value_resolver(dir, value)
    }

    async fn set(
        h: &FakeHelper,
        fx: &RuntimeFixture,
        name: &str,
        key: Option<&str>,
        value: Option<&str>,
    ) -> Result<SecretWritten> {
        let root = format!("{}/{APPS}", fx.path().display());
        let inv = testing::inventory(&root, None);
        let op_ref = OpRef::parse("op://vault/item/field").unwrap();
        let resolver = resolver(fx.path(), value);
        let key = key.map(|k| EnvKey::parse(k).unwrap());
        secret_set_matched(
            h,
            &inv,
            &testing::cfg(),
            crate::caller::CallerRole::Admin,
            testing::matched(),
            SecretWrite {
                name,
                key: key.as_ref(),
                op_ref: &op_ref,
                resolver: &resolver,
                transform: SecretTransform::None,
                owner: None,
                group: None,
                holder: crate::files::apply::write_holder(HolderTool::Mcp, "secret.set", None),
            },
        )
        .await
    }

    fn mode(p: &std::path::Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    #[tokio::test]
    async fn a_new_secret_is_created_0400_in_a_new_0700_directory() {
        let Some(fx) = fx(|_| {}) else { return };
        let h = fx.helper();
        let w = set(&h, &fx, "db-password", None, Some("s3cret"))
            .await
            .unwrap();
        let file = secrets(fx.path()).join("db-password");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "s3cret");
        assert_eq!(mode(&file), 0o400);
        assert_eq!(mode(&secrets(fx.path())), 0o700);
        assert_eq!(w.result.size, 6);
        assert!(w.result.path.ends_with("/apps/myapp/secrets/db-password"));
        assert!(w.result.mtime.is_some());
        assert_eq!(w.snapshot, None);
        assert_eq!(h.sessions().len(), 1);
        assert_eq!(h.sessions()[0].params.keys[0].name, "myapp");
    }

    /// An existing secret is replaced whole and set back to `0400`, and no
    /// digest of either value is surfaced.
    #[tokio::test]
    async fn an_existing_secret_is_replaced_in_place() {
        let Some(fx) = fx(|t| {
            std::fs::create_dir_all(secrets(t)).unwrap();
            let f = secrets(t).join("tok");
            std::fs::write(&f, "old").unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let w = set(&h, &fx, "tok", None, Some("new-value")).await.unwrap();
        let file = secrets(fx.path()).join("tok");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "new-value");
        assert_eq!(mode(&file), 0o400, "a secret is always 0400");
        assert!(w.warnings.is_empty(), "{:?}", w.warnings);
        assert_eq!(w.result.size, 9);
        let rendered = format!("{w:?}");
        assert!(!rendered.contains(&crate::files::model::content_hash("old")));
    }

    #[tokio::test]
    async fn one_env_key_is_spliced_on_the_node() {
        let Some(fx) = fx(|t| {
            std::fs::create_dir_all(secrets(t)).unwrap();
            std::fs::write(
                secrets(t).join("app.env"),
                "# app\nDB_PASSWORD=old\nOTHER=x\n",
            )
            .unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let w = set(&h, &fx, "app.env", Some("DB_PASSWORD"), Some("n$ew"))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(secrets(fx.path()).join("app.env")).unwrap(),
            "# app\nDB_PASSWORD='n$ew'\nOTHER=x\n"
        );
        assert_eq!(w.result.key.as_deref(), Some("DB_PASSWORD"));
    }

    /// A file the splice would refuse is refused before the reference is
    /// resolved: the stub resolver fails if it is ever called.
    #[tokio::test]
    async fn a_repeated_key_is_refused_before_the_reference_is_resolved() {
        let Some(fx) = fx(|t| {
            std::fs::create_dir_all(secrets(t)).unwrap();
            std::fs::write(secrets(t).join("app.env"), "A=1\nA=2\n").unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let err = set(&h, &fx, "app.env", Some("B"), None).await.unwrap_err();
        let HlError::InvalidInput { message } = &err else {
            panic!("expected invalid_input, got {err:?}");
        };
        assert!(message.contains("more than once"), "{message}");
        assert!(h.sessions().is_empty());
    }

    #[tokio::test]
    async fn a_value_an_env_file_cannot_hold_is_refused_before_the_lock() {
        let Some(fx) = fx(|_| {}) else { return };
        let h = fx.helper();
        let err = set(&h, &fx, "app.env", Some("K"), Some("it's"))
            .await
            .unwrap_err();
        assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
        assert!(h.sessions().is_empty());
    }

    #[tokio::test]
    async fn the_listing_names_secrets_and_env_keys_never_values() {
        let Some(fx) = fixture(|t| {
            std::fs::create_dir_all(secrets(t)).unwrap();
            std::fs::write(secrets(t).join("tok"), "abc\n").unwrap();
            std::fs::set_permissions(
                secrets(t).join("tok"),
                std::fs::Permissions::from_mode(0o400),
            )
            .unwrap();
            std::fs::write(secrets(t).join("app.env"), "A=CANARY\nB=2\n").unwrap();
            std::fs::write(secrets(t).join("bad.env"), "not an assignment\n").unwrap();
            std::fs::write(
                secrets(t).join("id_ed25519"),
                "-----BEGIN OPENSSH PRIVATE KEY-----\nCANARY\n-----END OPENSSH PRIVATE KEY-----\n",
            )
            .unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let r = testing::resolve(
            &h,
            &fx,
            &FileSelector::Relative(".".into()),
            Operation::Enumerate,
        )
        .await
        .unwrap();
        let listed = list_secrets(&h, r).await.unwrap();
        let names: Vec<&str> = listed.secrets.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["app.env", "bad.env", "id_ed25519", "tok"]);
        let env = &listed.secrets[0];
        assert_eq!(env.kind, SecretKind::Env);
        assert_eq!(
            env.keys.as_deref(),
            Some(&["A".to_string(), "B".to_string()][..])
        );
        let lens: Vec<(&str, Option<u64>)> = env
            .key_lengths
            .as_deref()
            .unwrap()
            .iter()
            .map(|k| (k.key.as_str(), k.value_len))
            .collect();
        assert_eq!(lens, [("A", Some(6)), ("B", Some(1))]);
        assert!(listed.secrets[1].keys_error.is_some());
        assert_eq!(listed.secrets[2].kind, SecretKind::PrivateKey);
        let tok = &listed.secrets[3];
        assert_eq!(tok.kind, SecretKind::File);
        assert_eq!((tok.size, tok.value_len), (4, Some(3)));
        assert_eq!(tok.mode, "0400");
        assert!(!tok.owner.is_empty() && !tok.group.is_empty());
        assert!(tok.keys.is_none());
        let shown = format!("{listed:?} {}", serde_json::to_string(&listed).unwrap());
        assert!(
            !shown.contains("CANARY") && !shown.contains("abc"),
            "{shown}"
        );
        assert!(!shown.contains("sha256"), "{shown}");
        // One call names everything: no file is read out.
        let ops: Vec<String> = h.logged().iter().map(|c| c.op.clone()).collect();
        assert!(ops.iter().all(|op| op != "file.read"), "{ops:?}");
        assert_eq!(ops.iter().filter(|op| *op == "secret.list").count(), 1);
    }

    #[tokio::test]
    async fn a_service_without_a_secret_directory_lists_empty() {
        let Some(fx) = fixture(|_| {}) else { return };
        let h = fx.helper();
        let r = testing::resolve(
            &h,
            &fx,
            &FileSelector::Relative(".".into()),
            Operation::Enumerate,
        )
        .await
        .unwrap();
        assert!(list_secrets(&h, r).await.unwrap().secrets.is_empty());
    }
}

/// `secret_generate_matched` and `secret_copy_matched` against the helper's
/// real secret ops, over a tempdir.
#[cfg(test)]
mod generate_copy_tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::files::testing::{self, APPS, fixture};
    use crate::priv_client::testing::{FakeHelper, RuntimeFixture};
    use hlctrl_priv::proto::method::Method;
    use hlctrl_priv::proto::ops::HolderTool;

    fn secrets(t: &std::path::Path, project: &str) -> std::path::PathBuf {
        t.join(APPS).join(project).join("secrets")
    }

    /// `myapp` (the fixture's) and `seerr`, both under `apps`.
    fn two_projects(layout: impl FnOnce(&std::path::Path)) -> Option<RuntimeFixture> {
        fixture(|t| {
            let seerr = t.join(APPS).join("seerr");
            std::fs::create_dir_all(&seerr).unwrap();
            std::fs::write(seerr.join("compose.yaml"), "services: {}\n").unwrap();
            layout(t);
        })
    }

    fn matched(project: &str, node: &str) -> ServiceMatch {
        ServiceMatch {
            project: project.into(),
            service: project.into(),
            container: project.into(),
            node: node.into(),
            ..testing::matched()
        }
    }

    fn holder(op: &str) -> Holder {
        crate::files::apply::write_holder(HolderTool::Mcp, op, None)
    }

    async fn generate(
        h: &FakeHelper,
        fx: &RuntimeFixture,
        name: &str,
        key: Option<&EnvKey>,
        replace: bool,
    ) -> Result<SecretWritten> {
        let inv = testing::inventory(&format!("{}/{APPS}", fx.path().display()), None);
        secret_generate_matched(
            h,
            &inv,
            &testing::cfg(),
            crate::caller::CallerRole::Admin,
            testing::matched(),
            GenerateRequest {
                target: SecretTarget { name, key },
                bytes: SecretBytes::default(),
                alphabet: SecretAlphabet::Hex,
                replace,
                holder: holder("secret.generate"),
            },
        )
        .await
    }

    async fn copy(
        h: &FakeHelper,
        fx: &RuntimeFixture,
        from: SecretTarget<'_>,
        to: SecretTarget<'_>,
        to_node: &str,
    ) -> Result<SecretWritten> {
        let inv = testing::inventory(&format!("{}/{APPS}", fx.path().display()), None);
        secret_copy_matched(
            h,
            &inv,
            &testing::cfg(),
            crate::caller::CallerRole::Admin,
            matched("myapp", "box4"),
            matched("seerr", to_node),
            CopyRequest {
                from,
                to,
                replace: false,
                holder: holder("secret.copy"),
            },
        )
        .await
    }

    #[tokio::test]
    async fn a_generated_secret_is_written_on_the_node_and_reported_without_it() {
        let Some(fx) = fixture(|_| {}) else { return };
        let h = fx.helper();
        let w = generate(&h, &fx, "api-token", None, false).await.unwrap();
        let file = secrets(fx.path(), "myapp").join("api-token");
        let value = std::fs::read_to_string(&file).unwrap();
        assert_eq!(value.len(), 64);
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o7777,
            0o400
        );
        assert_eq!(w.result.created, Some(true));
        assert_eq!(w.result.replaced, Some(false));
        assert_eq!(w.result.size, 64);
        assert_eq!(h.sessions().len(), 1);
        assert_eq!(h.sessions()[0].params.holder.op, "secret.generate");
        let shown = format!("{w:?} {}", w.to_value(serde_json::json!(null)));
        assert!(!shown.contains(&value), "{shown}");
        assert_eq!(
            h.logged()
                .iter()
                .filter(|c| c.op == Method::SecretGenerate.as_str())
                .count(),
            1
        );

        // An existing value is a conflict unless replaced.
        let err = generate(&h, &fx, "api-token", None, false)
            .await
            .unwrap_err();
        assert!(!format!("{err:?}").contains(&value));
        let HlError::Helper { error, .. } = &err else {
            panic!("{err:?}");
        };
        assert_eq!(error.data.get("reason"), Some(&serde_json::json!("exists")));
    }

    /// A replaced whole secret at another mode is set back to `0400`.
    #[tokio::test]
    async fn a_replaced_secret_is_set_back_to_0400() {
        let Some(fx) = fixture(|t| {
            std::fs::create_dir_all(secrets(t, "myapp")).unwrap();
            let f = secrets(t, "myapp").join("tok");
            std::fs::write(&f, "old").unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let w = generate(&h, &fx, "tok", None, true).await.unwrap();
        let file = secrets(fx.path(), "myapp").join("tok");
        assert_ne!(std::fs::read_to_string(&file).unwrap(), "old");
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o7777,
            0o400
        );
        assert_eq!(w.result.replaced, Some(true));
        assert!(w.warnings.is_empty(), "{:?}", w.warnings);
    }

    #[tokio::test]
    async fn a_generated_env_key_is_spliced_into_the_env_file() {
        let Some(fx) = fixture(|t| {
            std::fs::create_dir_all(secrets(t, "myapp")).unwrap();
            std::fs::write(secrets(t, "myapp").join("app.env"), "A='1'\n").unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let key = EnvKey::parse("SECRET_KEY").unwrap();
        let w = generate(&h, &fx, "app.env", Some(&key), false)
            .await
            .unwrap();
        let text = std::fs::read_to_string(secrets(fx.path(), "myapp").join("app.env")).unwrap();
        assert!(text.starts_with("A='1'\nSECRET_KEY='"), "{text}");
        assert_eq!(
            w.changelog_subject(),
            format!("{} (key SECRET_KEY)", w.result.path)
        );
    }

    #[tokio::test]
    async fn a_bad_pairing_is_refused_before_any_node_is_asked() {
        let Some(fx) = fixture(|_| {}) else { return };
        let h = fx.helper();
        let key = EnvKey::parse("K").unwrap();
        for (name, key) in [("app.env", None), ("plain", Some(&key))] {
            let err = generate(&h, &fx, name, key, false).await.unwrap_err();
            assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
        }
        assert!(h.calls().is_empty());
        assert!(h.logged().is_empty());
    }

    #[tokio::test]
    async fn a_copy_moves_the_value_inside_the_helper_under_both_locks() {
        let Some(fx) = two_projects(|t| {
            std::fs::create_dir_all(secrets(t, "myapp")).unwrap();
            std::fs::write(
                secrets(t, "myapp").join("myapp.env"),
                "API_KEY='CANARY-sonarr'\n",
            )
            .unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let from_key = EnvKey::parse("API_KEY").unwrap();
        let to_key = EnvKey::parse("SONARR_API_KEY").unwrap();
        let w = copy(
            &h,
            &fx,
            SecretTarget {
                name: "myapp.env",
                key: Some(&from_key),
            },
            SecretTarget {
                name: "seerr.env",
                key: Some(&to_key),
            },
            "box4",
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(secrets(fx.path(), "seerr").join("seerr.env")).unwrap(),
            "SONARR_API_KEY='CANARY-sonarr'\n"
        );
        let mut locked: Vec<String> = h.sessions()[0]
            .params
            .keys
            .iter()
            .map(|k| k.name.clone())
            .collect();
        locked.sort();
        assert_eq!(locked, ["myapp", "seerr"]);
        assert_eq!(w.result.service, "seerr");
        let subject = w.changelog_subject();
        assert!(
            subject.contains("/seerr/secrets/seerr.env (key SONARR_API_KEY) from ")
                && subject.ends_with("/myapp/secrets/myapp.env (key API_KEY)"),
            "{subject}"
        );
        let shown = format!(
            "{w:?} {} {:?}",
            w.to_value(serde_json::json!(null)),
            h.calls()
        );
        assert!(!shown.contains("CANARY"), "{shown}");
    }

    #[tokio::test]
    async fn a_copy_across_nodes_or_shapes_is_refused_before_any_node_is_asked() {
        let Some(fx) = two_projects(|_| {}) else {
            return;
        };
        let h = fx.helper();
        let key = EnvKey::parse("K").unwrap();
        let whole = SecretTarget {
            name: "pw",
            key: None,
        };
        let env = SecretTarget {
            name: "a.env",
            key: Some(&key),
        };
        let err = copy(&h, &fx, whole, whole, "vega").await.unwrap_err();
        let HlError::InvalidInput { message } = &err else {
            panic!("{err:?}");
        };
        assert!(message.contains("within one node"), "{message}");
        for (from, to) in [(whole, env), (env, whole)] {
            let err = copy(&h, &fx, from, to, "box4").await.unwrap_err();
            assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
        }
        assert!(h.calls().is_empty());
        assert!(h.logged().is_empty());
        assert!(h.sessions().is_empty());
    }

    async fn delete(
        h: &FakeHelper,
        fx: &RuntimeFixture,
        caller: crate::caller::CallerRole,
        name: &str,
        key: Option<&EnvKey>,
    ) -> Result<SecretDeleted> {
        let inv = testing::inventory(&format!("{}/{APPS}", fx.path().display()), None);
        secret_delete_matched(
            h,
            &inv,
            &testing::cfg(),
            caller,
            testing::matched(),
            DeleteRequest {
                name,
                key,
                holder: holder("secret.delete"),
            },
        )
        .await
    }

    /// A whole secret is unlinked and one env key's line removed, each in
    /// one lock session, and nothing of either value is reported.
    #[tokio::test]
    async fn a_secret_or_one_env_key_is_deleted_under_the_project_lock() {
        let Some(fx) = fixture(|t| {
            std::fs::create_dir_all(secrets(t, "myapp")).unwrap();
            std::fs::write(secrets(t, "myapp").join("tok"), "CANARY-tok").unwrap();
            std::fs::write(
                secrets(t, "myapp").join("app.env"),
                "A=CANARY-a\nB='CANARY-b'\n",
            )
            .unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let admin = crate::caller::CallerRole::Admin;
        let key = EnvKey::parse("B").unwrap();
        let d = delete(&h, &fx, admin.clone(), "app.env", Some(&key))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(secrets(fx.path(), "myapp").join("app.env")).unwrap(),
            "A=CANARY-a\n"
        );
        assert_eq!(d.result.key.as_deref(), Some("B"));
        assert_eq!((d.result.size_before, d.result.size), (24, Some(11)));
        assert!(d.changelog_subject().ends_with("/secrets/app.env (key B)"));
        let d = delete(&h, &fx, admin, "tok", None).await.unwrap();
        assert!(!secrets(fx.path(), "myapp").join("tok").exists());
        assert_eq!((d.result.size_before, d.result.size), (10, None));
        assert!(d.result.path.ends_with("/apps/myapp/secrets/tok"));
        let shown = format!("{d:?} {}", d.to_value(serde_json::json!(null)));
        assert!(!shown.contains("CANARY"), "{shown}");
        assert_eq!(h.sessions().len(), 2);
        for s in h.sessions() {
            assert_eq!(s.params.holder.op, "secret.delete");
            assert_eq!(s.params.keys[0].name, "myapp");
        }
        let deletes = h
            .logged()
            .iter()
            .filter(|c| c.op == Method::SecretDelete.as_str())
            .count();
        assert_eq!(deletes, 2);
    }

    // ---- the read-back after a delete --------------------------------------
    //
    // The delete reports what the node did; the listing after it reports
    // whether the secret is gone. One listing answers both, and it is the one
    // `homelab_secret_list` serves, so the answer is what a caller would see
    // by going and looking. Neither caller can lose it: the MCP tool and the
    // `hlctrl` command render the same `exists` / `key_present`.

    use hlctrl_priv::proto::fs_ops::{SecretInfo, SecretKeyLen, SecretKind};
    use hlctrl_priv::proto::{ErrorKind, HelperError};

    /// One entry of a project's `secrets/`, as the helper lists it.
    fn listed(name: &str, keys: Option<Vec<&str>>) -> SecretInfo {
        SecretInfo {
            name: name.into(),
            kind: if keys.is_some() {
                SecretKind::Env
            } else {
                SecretKind::File
            },
            size: 10,
            mtime_ns: 0,
            uid: 1000,
            gid: 1000,
            owner: None,
            group: None,
            mode: 0o100600,
            value_len: None,
            keys: keys.map(|ks| {
                ks.into_iter()
                    .map(|k| SecretKeyLen {
                        key: k.into(),
                        value_len: Some(1),
                    })
                    .collect()
            }),
            keys_error: None,
        }
    }

    /// The listing still shows the file after the delete: `verify_failed`,
    /// naming the secret, and the read-back read no value.
    #[tokio::test]
    async fn a_secret_still_listed_after_the_delete_is_verify_failed() {
        let Some(fx) = fixture(|t| {
            std::fs::create_dir_all(secrets(t, "myapp")).unwrap();
            std::fs::write(secrets(t, "myapp").join("tok"), "x").unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        h.on::<SecretList, _>(|_| {
            Ok(hlctrl_priv::proto::fs_ops::SecretListResult {
                entries: vec![listed("tok", None)],
            })
        });
        let err = delete(&h, &fx, crate::caller::CallerRole::Admin, "tok", None)
            .await
            .unwrap_err();
        match &err {
            HlError::VerifyFailed { message, data } => {
                assert!(message.contains("tok"), "{message}");
                assert_eq!(data.get("what"), Some(&json!("secret")));
                assert_eq!(data.get("exists"), Some(&json!(true)));
                assert_eq!(data.get("name"), Some(&json!("tok")));
            }
            other => panic!("{other:?}"),
        }
        let body = crate::error::envelope(&err);
        assert_eq!(body["error"], "verify_failed");
        assert_eq!(body["data"].get("key"), None, "no key was named");
    }

    /// The env file is still there and still sets the key: `verify_failed`,
    /// naming the key beside the file.
    #[tokio::test]
    async fn a_key_still_set_after_the_delete_is_verify_failed() {
        let Some(fx) = fixture(|t| {
            std::fs::create_dir_all(secrets(t, "myapp")).unwrap();
            std::fs::write(secrets(t, "myapp").join("app.env"), "A=1\nB=2\n").unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        h.on::<SecretList, _>(|_| {
            Ok(hlctrl_priv::proto::fs_ops::SecretListResult {
                entries: vec![listed("app.env", Some(vec!["A", "B"]))],
            })
        });
        let key = EnvKey::parse("B").unwrap();
        let err = delete(
            &h,
            &fx,
            crate::caller::CallerRole::Admin,
            "app.env",
            Some(&key),
        )
        .await
        .unwrap_err();
        match &err {
            HlError::VerifyFailed { data, .. } => {
                assert_eq!(data.get("what"), Some(&json!("secret key")));
                assert_eq!(data.get("key"), Some(&json!("B")));
                assert_eq!(data.get("key_present"), Some(&json!(true)));
            }
            other => panic!("{other:?}"),
        }
    }

    /// The listing came back without the key: the delete is confirmed, and the
    /// result says so with `key_present: false`. A key delete asks nothing
    /// about the file, so it carries no `exists`.
    #[tokio::test]
    async fn a_key_the_listing_no_longer_shows_is_reported_gone() {
        let Some(fx) = fixture(|t| {
            std::fs::create_dir_all(secrets(t, "myapp")).unwrap();
            std::fs::write(secrets(t, "myapp").join("app.env"), "A=1\nB=2\n").unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        h.on::<SecretList, _>(|_| {
            Ok(hlctrl_priv::proto::fs_ops::SecretListResult {
                entries: vec![listed("app.env", Some(vec!["A"]))],
            })
        });
        let key = EnvKey::parse("B").unwrap();
        let d = delete(
            &h,
            &fx,
            crate::caller::CallerRole::Admin,
            "app.env",
            Some(&key),
        )
        .await
        .unwrap();
        assert_eq!(d.key_present, PostState::There(false));
        assert_eq!(d.exists, PostState::NotRead);
        let body = d.to_value(serde_json::json!(null));
        assert_eq!(body["key_present"], serde_json::json!(false));
        assert!(body.get("exists").is_none(), "{body}");
    }

    /// A listing the node could not answer is not the delete's failure: the
    /// delete stands and the read-back is null.
    #[tokio::test]
    async fn a_listing_that_cannot_be_read_leaves_the_read_back_null() {
        let Some(fx) = fixture(|t| {
            std::fs::create_dir_all(secrets(t, "myapp")).unwrap();
            std::fs::write(secrets(t, "myapp").join("tok"), "x").unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        h.on::<SecretList, _>(|_| Err(HelperError::new(ErrorKind::Internal, "helper died")));
        let d = delete(&h, &fx, crate::caller::CallerRole::Admin, "tok", None)
            .await
            .unwrap();
        assert_eq!(d.exists, PostState::Unknown);
        assert_eq!(d.key_present, PostState::NotRead);
        assert_eq!(
            d.to_value(serde_json::json!(null))["exists"],
            serde_json::Value::Null
        );
    }

    /// A missing secret or key is `not_found` before any lock or snapshot; a
    /// key on a file that is not an env file is refused before any node is
    /// asked.
    #[tokio::test]
    async fn a_delete_of_nothing_takes_no_lock() {
        let Some(fx) = fixture(|t| {
            std::fs::create_dir_all(secrets(t, "myapp")).unwrap();
            std::fs::write(secrets(t, "myapp").join("app.env"), "A=1\n").unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let admin = crate::caller::CallerRole::Admin;
        let key = EnvKey::parse("B").unwrap();
        for (name, key) in [("gone", None), ("app.env", Some(&key))] {
            let err = delete(&h, &fx, admin.clone(), name, key).await.unwrap_err();
            assert!(matches!(err, HlError::NotFound { .. }), "{name}: {err:?}");
        }
        assert!(h.sessions().is_empty());
        let calls = h.logged().len();
        for (name, key) in [("pw", Some(&key)), ("../compose.yaml", None)] {
            let err = delete(&h, &fx, admin.clone(), name, key).await.unwrap_err();
            assert!(
                matches!(err, HlError::InvalidInput { .. }),
                "{name}: {err:?}"
            );
        }
        assert_eq!(h.logged().len(), calls, "refused before any node is asked");
    }

    /// A tenant deletes within its project: the helper, which confines a
    /// tenant role to its projects, serves it.
    #[tokio::test]
    async fn a_tenant_deletes_within_its_project() {
        let Some(fx) = fixture(|t| {
            std::fs::create_dir_all(secrets(t, "myapp")).unwrap();
            std::fs::write(secrets(t, "myapp").join("tok"), "x").unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let tenant = crate::caller::CallerRole::Tenant(crate::caller::TenantAllowance::none());
        delete(&h, &fx, tenant, "tok", None).await.unwrap();
        assert!(!secrets(fx.path(), "myapp").join("tok").exists());
        assert!(
            h.logged()
                .iter()
                .any(|c| c.op == "secret.delete" && c.code == 0)
        );
    }

    // ---- the delete's preflight -------------------------------------------
    //
    // `secret_delete_preflight` is the delete's two reads without the delete:
    // no `secret.delete` is sent, no lock session is opened, nothing is
    // snapshotted or logged, and no value is anywhere in the answer.

    async fn pre(
        h: &FakeHelper,
        fx: &RuntimeFixture,
        caller: crate::caller::CallerRole,
        name: &str,
        key: Option<&EnvKey>,
    ) -> Result<SecretDeletePreflight> {
        let inv = testing::inventory(&format!("{}/{APPS}", fx.path().display()), None);
        secret_delete_preflight(
            h,
            &inv,
            &testing::cfg(),
            caller,
            testing::matched(),
            name,
            key,
        )
        .await
    }

    /// How many times the helper served `op`. The runtime-backed fixture
    /// records every call in the log, not in the canned-handler call list.
    fn served(h: &FakeHelper, op: Method) -> usize {
        h.logged().iter().filter(|c| c.op == op.as_str()).count()
    }

    /// The two secrets of the preflight fixture: a file and an env file, each
    /// with a value no answer may repeat.
    fn two_secrets(t: &std::path::Path) {
        std::fs::create_dir_all(secrets(t, "myapp")).unwrap();
        std::fs::write(secrets(t, "myapp").join("tok"), "CANARY-tok").unwrap();
        std::fs::write(
            secrets(t, "myapp").join("app.env"),
            "A=CANARY-a\nB='CANARY-b'\n",
        )
        .unwrap();
    }

    /// A secret that is there is reported as removable, with its metadata and
    /// no value: the delete is never sent, nothing is locked, and the file is
    /// still on the node afterwards.
    #[tokio::test]
    async fn a_secret_that_is_there_would_be_removed_and_is_not() {
        let Some(fx) = fixture(two_secrets) else {
            return;
        };
        let h = fx.helper();
        let pre = pre(&h, &fx, crate::caller::CallerRole::Admin, "tok", None)
            .await
            .unwrap();
        assert_eq!(pre.name, "tok");
        assert!(pre.exists);
        assert_eq!(pre.kind, Some(Kind::File));
        assert_eq!(pre.size, Some(10));
        assert_eq!(pre.would, SecretWould::Remove);
        assert_eq!(pre.would_refuse, None);
        assert_eq!(pre.keys, None);
        let body = serde_json::to_value(&pre).unwrap();
        assert_eq!(body["would"], "remove");
        assert_eq!(body["kind"], "file");
        assert!(body.get("would_refuse").is_none(), "{body}");
        assert!(!body.to_string().contains("CANARY"), "{body}");
        // One read, and not the delete: no listing, no lock session, no
        // snapshot, and the secret is where it was.
        assert_eq!(served(&h, Method::PathStat), 1);
        assert_eq!(served(&h, Method::SecretDelete), 0);
        assert_eq!(served(&h, Method::SecretList), 0);
        assert!(h.sessions().is_empty(), "a preflight takes no lock");
        assert!(secrets(fx.path(), "myapp").join("tok").exists());
    }

    /// A secret that is not there is `nothing`, not the delete's `not_found`:
    /// the point of asking is whether there is anything to remove.
    #[tokio::test]
    async fn a_secret_that_is_not_there_would_be_left_alone() {
        let Some(fx) = fixture(two_secrets) else {
            return;
        };
        let h = fx.helper();
        let pre = pre(&h, &fx, crate::caller::CallerRole::Admin, "gone", None)
            .await
            .unwrap();
        assert!(!pre.exists);
        assert_eq!(pre.kind, None);
        assert_eq!(pre.would, SecretWould::Nothing);
        assert_eq!(pre.would_refuse, None);
        assert_eq!(served(&h, Method::SecretDelete), 0);
        assert!(h.sessions().is_empty());
    }

    /// One key of an env file: the answer names the file's keys and which one
    /// goes, and a key the file does not set is `nothing`. Neither answer is a
    /// value.
    #[tokio::test]
    async fn one_env_key_is_reported_as_the_key_it_is() {
        let Some(fx) = fixture(two_secrets) else {
            return;
        };
        let h = fx.helper();
        let admin = crate::caller::CallerRole::Admin;
        let set = EnvKey::parse("B").unwrap();
        let found = pre(&h, &fx, admin.clone(), "app.env", Some(&set))
            .await
            .unwrap();
        assert_eq!(found.key.as_deref(), Some("B"));
        assert_eq!(found.kind, Some(Kind::File));
        assert_eq!(
            found.keys.as_deref(),
            Some(["A".to_string(), "B".to_string()].as_slice())
        );
        assert_eq!(found.key_present, Some(true));
        assert_eq!(
            found.keys_removed.as_deref(),
            Some(["B".to_string()].as_slice())
        );
        assert_eq!(found.would, SecretWould::Remove);
        let body = serde_json::to_value(&found).unwrap();
        assert_eq!(body["keys_removed"][0], "B");
        assert!(!body.to_string().contains("CANARY"), "{body}");
        let missing = EnvKey::parse("C").unwrap();
        let absent = pre(&h, &fx, admin, "app.env", Some(&missing))
            .await
            .unwrap();
        assert_eq!(absent.key_present, Some(false));
        assert_eq!(absent.keys_removed, None);
        assert_eq!(absent.would, SecretWould::Nothing);
        assert_eq!(served(&h, Method::SecretDelete), 0);
        assert!(h.sessions().is_empty());
        // The env file is still there, with both keys.
        assert_eq!(
            std::fs::read_to_string(secrets(fx.path(), "myapp").join("app.env")).unwrap(),
            "A=CANARY-a\nB='CANARY-b'\n"
        );
    }

    /// The three paths the delete refuses without touching are reported the
    /// same way the helper refuses them, and the call is ok.
    #[tokio::test]
    async fn a_symlink_a_directory_and_a_hardlink_are_reported_as_refused() {
        let Some(fx) = fixture(|t| {
            two_secrets(t);
            std::os::unix::fs::symlink("tok", secrets(t, "myapp").join("link")).unwrap();
            std::fs::create_dir_all(secrets(t, "myapp").join("adir")).unwrap();
            std::fs::hard_link(
                secrets(t, "myapp").join("tok"),
                secrets(t, "myapp").join("dup"),
            )
            .unwrap();
        }) else {
            return;
        };
        let h = fx.helper();
        let admin = crate::caller::CallerRole::Admin;
        for (name, error, detail) in [
            ("link", "denied", "symlink"),
            ("adir", "helper", "kind"),
            ("dup", "helper", "hardlinked"),
        ] {
            let pre = pre(&h, &fx, admin.clone(), name, None)
                .await
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(pre.would, SecretWould::Refuse, "{name}: {pre:?}");
            assert!(pre.exists, "{name}: {pre:?}");
            let r = pre
                .would_refuse
                .unwrap_or_else(|| panic!("{name}: no refusal"));
            assert_eq!(r["error"], error, "{name}: {r}");
            let named = r["data"]["reason"].as_str().or(r["data"]["rule"].as_str());
            assert_eq!(named, Some(detail), "{name}: {r}");
        }
        assert_eq!(served(&h, Method::SecretDelete), 0);
        assert!(h.sessions().is_empty());
        // The link is still a link: nothing was followed or unlinked.
        assert!(
            std::fs::symlink_metadata(secrets(fx.path(), "myapp").join("link"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    /// A helper that did not judge the target says nothing about what the
    /// delete would do: that failure is the preflight's own error, not a
    /// `would_refuse`.
    #[tokio::test]
    async fn a_helper_that_did_not_judge_is_the_preflights_error() {
        let Some(fx) = fixture(two_secrets) else {
            return;
        };
        let h = fx.helper();
        h.on::<hlctrl_priv::proto::fs_ops::PathStat, _>(|_| {
            Err(hlctrl_priv::proto::HelperError::new(
                hlctrl_priv::proto::ErrorKind::Internal,
                "helper died",
            ))
        });
        let err = pre(&h, &fx, crate::caller::CallerRole::Admin, "tok", None)
            .await
            .unwrap_err();
        assert!(matches!(err, HlError::Helper { .. }), "{err:?}");
        assert_eq!(served(&h, Method::SecretDelete), 0);
    }

    /// The call refusals are the delete's own, made before any node is asked:
    /// a bad name, and a key on a name that is not an env file.
    #[tokio::test]
    async fn the_preflights_call_refusals_are_the_deletes() {
        let Some(fx) = fixture(two_secrets) else {
            return;
        };
        let h = fx.helper();
        let admin = crate::caller::CallerRole::Admin;
        let key = EnvKey::parse("A").unwrap();
        for (name, key) in [("../compose.yaml", None), ("tok", Some(&key))] {
            let err = pre(&h, &fx, admin.clone(), name, key).await.unwrap_err();
            assert!(
                matches!(err, HlError::InvalidInput { .. }),
                "{name}: {err:?}"
            );
        }
        assert!(h.logged().is_empty(), "refused before any node is asked");
    }
}
