//! The secret storage pattern: where a service's Docker secrets live, what is
//! never readable, listing, write-by-reference, and the drift lint.
//!
//! Secrets are separated from configuration by *location*, not by inspection:
//! a secret is a file under a service's secret directory, declared in compose
//! under top-level `secrets:` and delivered to the container at
//! `/run/secrets/<name>`. That makes the deny rule unambiguous — no heuristics
//! decide whether a given file is sensitive.
//!
//! `.env` is ordinary configuration and is readable. The drift lint exists to
//! keep it that way.
//!
//! A secret whose name ends `.env` is an *env file*: `KEY=value` lines a
//! compose `env_file:` loads, for services that cannot read
//! `/run/secrets/<name>`. It is as unreadable as any other secret; the
//! listing names its keys, and [`secret_set`] with a key replaces one key's
//! value at a time.

use std::ops::Range;

use futures::future::join_all;
use zeroize::Zeroizing;

use crate::config::Config;
use crate::error::{HlError, Result};
use crate::files::apply::{Precondition, commit};
use crate::files::attrs::{AttrRequest, AttrWarning, Group, Mode, Owner};
use crate::files::model::{SecretEntry, SecretListResult, SecretSetResult};
use crate::files::read::read_file;
use crate::files::target::{
    FileSelector, ResolvedFile, check_path_in_secret_area, real_path, resolve_dir,
    resolve_file_in_secret_area,
};
use crate::frag;
use crate::fs::guard::Operation;
use crate::inventory::Inventory;
use crate::line::strip_line_ending;
use crate::remote_cmd::RemoteCmd;
use crate::resolver::op_cli::OpResolver;
use crate::resolver::transform::SecretTransform;
use crate::resolver::{OpRef, SecretValue};
use crate::ssh::SshRunner;

/// The directory, relative to a service's directory, holding its secrets.
pub const SECRETS_DIR: &str = "secrets";

/// File names that are never readable wherever they appear, regardless of the
/// secret directory: private keys and credential stores that services keep
/// beside their configuration.
const SECRET_FILE_NAMES: &[&str] = &[".htpasswd", "acme.json"];

/// Extensions that mark private key material.
const SECRET_EXTENSIONS: &[&str] = &["key", "pem", "p12", "pfx"];

/// Name prefixes that mark private key material.
const SECRET_NAME_PREFIXES: &[&str] = &["id_rsa", "id_ecdsa", "id_ed25519"];

/// Path components that open a filesystem's snapshot namespace: ZFS's
/// `.zfs/snapshot/<snap>/…` and btrfs/snapper's `.snapshots/<n>/…`. A file
/// reached through one is a past copy of a live file at a different path, so
/// every per-path rule for the live file — a block, a redaction — misses it.
/// Matched case-insensitively.
const SNAPSHOT_DIRS: &[&str] = &[".zfs", ".snapshots"];

/// Why `path` is refused because it reaches into a snapshot namespace, or
/// `None`.
pub(crate) fn snapshot_path_denied(path: &str) -> Option<&'static str> {
    path.split('/')
        .any(|c| SNAPSHOT_DIRS.iter().any(|d| d.eq_ignore_ascii_case(c)))
        .then_some("inside a filesystem snapshot directory")
}

/// Why a path is refused for reading, or `None` if it is not secret material.
///
/// This is the floor that applies to every read by every tool, and to every
/// entry a listing shows. The path guard separately blocks `/run/secrets/**`
/// and whatever the node's `fs_rules` block; this covers the per-service
/// secret directory, well-known secret file names, and snapshot directories
/// (`.zfs`, `.snapshots`), which the guard cannot express generically.
pub fn read_denied(path: &str) -> Option<&'static str> {
    if let Some(reason) = snapshot_path_denied(path) {
        return Some(reason);
    }
    if path.split('/').any(|c| c == SECRETS_DIR) {
        return Some("in a service secret directory");
    }

    let name = path.rsplit('/').next().unwrap_or(path);

    if SECRET_FILE_NAMES
        .iter()
        .any(|n| n.eq_ignore_ascii_case(name))
    {
        return Some("well-known secret file");
    }
    if SECRET_NAME_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return Some("private key");
    }
    if let Some(ext) = name.rsplit_once('.').map(|(_, e)| e)
        && SECRET_EXTENSIONS
            .iter()
            .any(|s| s.eq_ignore_ascii_case(ext))
    {
        return Some("private key material");
    }

    None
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

/// Shortest value considered for the entropy rule. Below this, high entropy is
/// indistinguishable from a short opaque identifier.
const MIN_ENTROPY_LEN: usize = 20;

/// Shannon entropy, in bits per character, above which a value of at least
/// [`MIN_ENTROPY_LEN`] characters is treated as secret-shaped. Base64 and hex
/// credentials sit well above it; words, paths, URLs and version strings sit
/// below.
const ENTROPY_BITS_PER_CHAR: f64 = 3.5;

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
    if let Ok(value) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(content) {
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

/// Whether a value's shape says it is a credential rather than configuration.
///
/// Values that are plainly structural — a URL, a path, something containing
/// whitespace, a number, a boolean — are excluded before entropy is measured,
/// because a long URL can clear the entropy bar on its own.
pub fn value_looks_random(value: &str) -> bool {
    let v = value.trim();

    if v.len() < MIN_ENTROPY_LEN
        || v.contains(char::is_whitespace)
        || v.contains("://")
        || v.starts_with('/')
        || v.starts_with('.')
        || v.eq_ignore_ascii_case("true")
        || v.eq_ignore_ascii_case("false")
        || v.chars().all(|c| c.is_ascii_digit() || c == '.')
    {
        return false;
    }

    shannon_bits_per_char(v) >= ENTROPY_BITS_PER_CHAR
}

fn shannon_bits_per_char(value: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut total = 0usize;
    for c in value.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let total = total as f64;
    -counts
        .values()
        .map(|&n| {
            let p = n as f64 / total;
            p * p.log2()
        })
        .sum::<f64>()
}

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

fn walk_yaml(value: &serde_yaml_ng::Value, out: &mut Vec<Finding>) {
    match value {
        serde_yaml_ng::Value::Mapping(map) => {
            for (k, v) in map {
                if let (Some(key), Some(scalar)) = (k.as_str(), scalar_text(v)) {
                    push_finding(out, key, &scalar);
                }
                walk_yaml(v, out);
            }
        }
        serde_yaml_ng::Value::Sequence(items) => {
            for item in items {
                walk_yaml(item, out);
            }
        }
        _ => {}
    }
}

fn scalar_text(value: &serde_yaml_ng::Value) -> Option<String> {
    match value {
        serde_yaml_ng::Value::String(s) => Some(s.clone()),
        serde_yaml_ng::Value::Number(n) => Some(n.to_string()),
        serde_yaml_ng::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Listing and write-by-reference
// ---------------------------------------------------------------------------

/// Mode for a secret file. Readable only by its owner; the owner is what makes
/// it reachable by the container through the bind mount.
const SECRET_MODE: Mode = Mode::from_bits(0o400);

/// Mode for the secret directory itself.
const SECRET_DIR_MODE: &str = "0700";

/// One entry per secret in a service's secret directory: `<name>\x1f<size>\x1f<mtime>`.
/// `%f` is the bare file name, which is all a caller may learn.
const LIST_SECRETS_SCRIPT: &str = r#"[ -d "$1" ] || exit 0
find -P "$1" -mindepth 1 -maxdepth 1 -type f -printf '%f\037%s\037%T@\n'"#;

/// Create the secret directory with its mode if absent; leave an existing one
/// alone. `deployer` is usually not its owner, so a chmod would fail, and on a
/// directory shared through a POSIX ACL it would reset the mask and revoke
/// `deployer`'s own access.
const ENSURE_DIR_SCRIPT: &str = r#"[ -d "$1" ] || mkdir -p -m "$2" -- "$1""#;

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

/// List the secrets a service has, by name.
///
/// Names, sizes and timestamps only — never content, and never a hash: a hash
/// of a low-entropy secret is a guessing oracle. An env file additionally
/// lists its key names: the file is read on the node and parsed here, and
/// only the names leave this function. A service with no secret directory
/// lists as empty rather than failing, since "none yet" is an ordinary state.
pub async fn secret_list(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
) -> Result<SecretListResult> {
    let resolved = resolve_dir(runner, inv, cfg, service, node, None).await?;
    let dir = secrets_dir(&resolved.service_dir);

    // Enumerating names is not reading secrets, so this is `Enumerate`, and
    // it goes through the secret-area check: the guard and containment still
    // apply, the secret floor deliberately does not — this is one of the two
    // callers entitled to look inside that directory at all.
    check_path_in_secret_area(
        &resolved.guard,
        &resolved.docker_root,
        &dir,
        Operation::Enumerate,
    )?;

    let cmd = RemoteCmd::new("sh")?
        .push_literal(frag!("-c"))
        .arg(LIST_SECRETS_SCRIPT)?
        .arg("sh")?
        .operand(&dir)?;
    let out = runner
        .run_remote(&resolved.host, &resolved.user, &cmd)
        .await?;

    let mut rows = Vec::new();
    for line in out.stdout.lines() {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split('\u{1f}');
        let (Some(name), Some(size), Some(mtime)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(HlError::Fs(format!(
                "unparseable secret listing row on {}: {line:?}",
                resolved.node
            )));
        };
        rows.push((name, size, mtime));
    }

    // Each env file costs a few round trips; they are independent, so they
    // run together rather than one after another.
    let key_lists = join_all(rows.iter().map(|(name, _, _)| async {
        if is_env_secret_name(name) {
            match env_file_keys(runner, &resolved, &dir, name).await {
                Ok(keys) => (Some(keys), None),
                Err(e) => (None, Some(e.to_string())),
            }
        } else {
            (None, None)
        }
    }))
    .await;

    let mut secrets: Vec<SecretEntry> = rows
        .into_iter()
        .zip(key_lists)
        .map(|((name, size, mtime), (keys, keys_error))| SecretEntry {
            name: name.to_string(),
            exists: true,
            size: size.parse().unwrap_or(0),
            // `%T@` is a float; the fractional part is noise here.
            mtime: mtime.split('.').next().unwrap_or("0").parse().unwrap_or(0),
            keys,
            keys_error,
        })
        .collect();
    secrets.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(SecretListResult {
        node: resolved.node,
        service: resolved.service,
        path: dir,
        secrets,
    })
}

/// Settle where secret `name` of `service` is written: validate the name,
/// create the secret directory if absent, and resolve the file inside it.
async fn secret_target(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    name: &str,
) -> Result<ResolvedFile> {
    validate_secret_name(name)?;

    let dir_target = resolve_dir(runner, inv, cfg, service, node, None).await?;
    let dir = secrets_dir(&dir_target.service_dir);
    check_path_in_secret_area(
        &dir_target.guard,
        &dir_target.docker_root,
        &dir,
        Operation::Mutate,
    )?;

    // The directory has to exist before the file's path can be resolved: the
    // resolver requires a real parent.
    let ensure = RemoteCmd::new("sh")?
        .push_literal(frag!("-c"))
        .arg(ENSURE_DIR_SCRIPT)?
        .arg("sh")?
        .operand(&dir)?
        .arg(SECRET_DIR_MODE)?;
    runner
        .run_remote(&dir_target.host, &dir_target.user, &ensure)
        .await?;

    let selector = FileSelector::Relative(format!("{SECRETS_DIR}/{name}"));
    resolve_file_in_secret_area(
        runner,
        inv,
        cfg,
        service,
        node,
        &selector,
        Operation::Mutate,
    )
    .await
}

/// Write `value` to the resolved secret file through
/// [`crate::files::apply::commit`]: in place when it exists (without reading
/// it), created `0400` (private from the first byte) when it does not.
///
/// The mode is always `0400`. `owner`/`group` default to the secret
/// directory's for a new secret, and are kept as they are for an existing one.
/// The one [`SecretValue::expose`] call is the write itself.
async fn store_secret(
    runner: &dyn SshRunner,
    resolved: ResolvedFile,
    name: &str,
    value: &SecretValue,
    owner: Option<&Owner>,
    group: Option<&Group>,
) -> Result<SecretWritten> {
    let expect = if resolved.exists {
        Precondition::Exists
    } else {
        Precondition::Absent
    };
    let request = AttrRequest {
        owner: owner.cloned(),
        group: group.cloned(),
        mode: Some(SECRET_MODE),
    };
    let outcome = commit(runner, &resolved, expect, value.expose(), &request, true).await?;

    Ok(SecretWritten {
        result: SecretSetResult {
            node: resolved.node,
            service: resolved.service,
            name: name.to_string(),
            key: None,
            path: resolved.path,
            size: outcome
                .meta
                .as_ref()
                .and_then(|m| m.size)
                .unwrap_or(outcome.bytes),
            mtime: outcome.meta.as_ref().map(|m| m.mtime),
        },
        warnings: outcome.warnings,
    })
}

/// A secret written by [`secret_set`].
#[derive(Debug)]
pub struct SecretWritten {
    /// What was written, as it is reported.
    pub result: SecretSetResult,
    /// Attribute steps after the write that failed: the secret is on the
    /// node, but these attributes are not what they should be, or could not
    /// be confirmed ([`crate::files::apply::CommitOutcome::warnings`]).
    pub warnings: Vec<AttrWarning>,
}

/// Write a secret from an `op://` reference, without the plaintext passing
/// through the caller.
///
/// The caller supplies a *pointer*; the server resolves it with its own
/// 1Password service account ([`crate::resolver::op_cli`]), applies
/// `transform`, and streams the result straight to the node's stdin. The
/// value is never returned, logged, or placed in an error.
///
/// `owner`/`group` default to the secret directory's, and the mode to `0400`.
/// The owner is what decides whether the container can read the file through
/// its bind mount.
///
/// With `key`, `name` must be an env file (ending `.env`) and only that key's
/// assignment is written, as `KEY='value'`: an existing assignment is
/// replaced in place, an absent one appended, an absent file created. An
/// existing env file keeps its owner, group and mode unless `owner`/`group`
/// say otherwise; a new one is created `0600`, owned by the SSH user (compose
/// reads an `env_file` client-side, as that user) and the secret directory's
/// group, unless `owner`/`group` are given. See [`locate_env_key`] and
/// [`check_env_value`] for what is refused.
#[allow(clippy::too_many_arguments)]
pub async fn secret_set(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    name: &str,
    key: Option<&EnvKey>,
    op_ref: &OpRef,
    resolver: &OpResolver,
    transform: SecretTransform,
    owner: Option<&Owner>,
    group: Option<&Group>,
) -> Result<SecretWritten> {
    validate_secret_set_target(name, key)?;
    let resolved = secret_target(runner, inv, cfg, service, node, name).await?;

    let Some(key) = key else {
        // Resolve only after the destination is settled, so an approval
        // prompt is never spent on a write that was going to fail anyway.
        let value = transform.apply(resolver.fetch(op_ref).await?)?;
        return store_secret(runner, resolved, name, &value, owner, group).await;
    };

    // The file is read and the key located before the value is fetched, for
    // the same reason: a file this cannot edit fails before the prompt.
    let before = if resolved.exists {
        Some(Zeroizing::new(read_file(runner, &resolved).await?.content))
    } else {
        None
    };
    let slot = match &before {
        Some(content) => locate_env_key(&resolved.path, content, key)?,
        None => EnvSlot::Append,
    };

    let value = transform.apply(resolver.fetch(op_ref).await?)?;
    check_env_value(key, value.expose())?;
    let after = splice_env_value(before.as_deref().map_or("", |c| c), &slot, key, &value);

    let (expect, request) = match &before {
        Some(content) => (
            Precondition::Content(content),
            AttrRequest {
                owner: owner.cloned(),
                group: group.cloned(),
                mode: None,
            },
        ),
        None => (
            Precondition::Absent,
            AttrRequest {
                owner: match owner {
                    Some(o) => Some(o.clone()),
                    None => Some(Owner::parse(&resolved.user)?),
                },
                group: group.cloned(),
                mode: Some(ENV_FILE_MODE),
            },
        ),
    };
    let outcome = commit(runner, &resolved, expect, &after, &request, true)
        .await
        .map_err(|e| withhold_content_digests(e, before.as_deref().map(|c| c.as_str())))?;

    Ok(SecretWritten {
        result: SecretSetResult {
            node: resolved.node,
            service: resolved.service,
            name: name.to_string(),
            key: Some(key.as_str().to_string()),
            path: resolved.path,
            size: outcome
                .meta
                .as_ref()
                .and_then(|m| m.size)
                .unwrap_or(outcome.bytes),
            mtime: outcome.meta.as_ref().map(|m| m.mtime),
        },
        warnings: outcome.warnings,
    })
}

/// A [`HlError::StaleRead`] from the content precondition carries the
/// SHA-256 of the env file as it was read and as it now is. For a secret that
/// digest is a guessing oracle, so it is replaced by a fixed marker; every
/// other error, and a `StaleRead` about presence or path, passes unchanged.
fn withhold_content_digests(e: HlError, before: Option<&str>) -> HlError {
    match (e, before) {
        (
            HlError::StaleRead {
                message,
                expected,
                actual: _,
            },
            Some(before),
        ) if expected == crate::files::model::content_hash(before) => HlError::StaleRead {
            message,
            expected: WITHHELD_DIGEST.to_string(),
            actual: WITHHELD_DIGEST.to_string(),
        },
        (e, _) => e,
    }
}

/// What a withheld secret digest reads as.
const WITHHELD_DIGEST: &str = "withheld";

// ---------------------------------------------------------------------------
// Env files
// ---------------------------------------------------------------------------
//
// The parser mirrors how compose reads an `env_file` closely enough to find
// assignments: a line `[export ]KEY=` or `KEY:` (leading whitespace allowed,
// whitespace before the separator allowed) assigns `KEY`; a value that opens a
// quote it does not close on its own line continues until a line that does,
// and those continuation lines assign nothing. Everything else — comments,
// blank lines, text that is not an assignment — is skipped.
//
// Lines are split by `split_inclusive('\n')` and [`strip_line_ending`], the
// same rule as `str::lines()`, because a replacement needs each line's byte
// offsets. Nothing is trimmed: a key is recognised by its pattern, never cut
// out of a trimmed line, and the bytes around it stay the file's own.

/// Suffix of a secret name that is an env file.
pub const ENV_FILE_SUFFIX: &str = ".env";

/// Mode for a newly created env file: compose reads it client-side, as the
/// SSH user that owns it.
const ENV_FILE_MODE: Mode = Mode::from_bits(0o600);

/// Whether secret `name` is an env file.
pub fn is_env_secret_name(name: &str) -> bool {
    name.ends_with(ENV_FILE_SUFFIX)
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

/// A key to set in an env file:`[A-Za-z_][A-Za-z0-9_]*`.
///
/// Narrower than what the parser recognises when listing (which also accepts
/// `.` and `-` after the first character, as compose does): a key this tool
/// writes is one every consumer of the file can read as a variable name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvKey(String);

impl EnvKey {
    /// Parse a caller-supplied key.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for an empty key or one outside
    /// `[A-Za-z_][A-Za-z0-9_]*` (wildcards, whitespace, `=` included).
    pub fn parse(s: &str) -> Result<Self> {
        let mut chars = s.chars();
        let valid = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        if valid {
            Ok(Self(s.to_string()))
        } else {
            Err(HlError::InvalidInput {
                message: format!("invalid env key {s:?}: must match [A-Za-z_][A-Za-z0-9_]*"),
            })
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for EnvKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// One assignment found in an env file. Positions only — never the value.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EnvAssignment {
    key: String,
    /// 1-based line number of the assignment.
    line_no: usize,
    /// Byte offset just past the `=` or `:` separator.
    value_start: usize,
    /// Byte offset of the end of the assignment's line, before its line
    /// ending.
    line_end: usize,
    /// The separator was `:` rather than `=`.
    colon: bool,
    /// The value opens a quote that its own line does not close.
    multi_line: bool,
}

/// Why an env file could not be parsed. Carries line numbers and key names,
/// never content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvParseError {
    #[error("the value of {key} opened on line {line} has no closing quote")]
    UnterminatedQuote { key: String, line: usize },
}

/// Every assignment in `content`, in file order.
fn parse_env_assignments(content: &str) -> std::result::Result<Vec<EnvAssignment>, EnvParseError> {
    let mut out: Vec<EnvAssignment> = Vec::new();
    // The quote a multi-line value is open in, and the index of the
    // assignment that opened it.
    let mut open: Option<(char, usize)> = None;
    let mut offset = 0;

    for (idx, raw) in content.split_inclusive('\n').enumerate() {
        let start = offset;
        offset += raw.len();
        let line = strip_line_ending(raw);

        if let Some((quote, _)) = open {
            if closes(quote, line) {
                open = None;
            }
            continue;
        }

        let Some((key, sep_end, colon)) = match_assignment(line) else {
            continue;
        };
        let rest = line[sep_end..].trim_start_matches(|c: char| c.is_ascii_whitespace());
        let opened = rest
            .chars()
            .next()
            .filter(|q| matches!(q, '\'' | '"'))
            .filter(|q| !closes(*q, &rest[1..]));
        out.push(EnvAssignment {
            key: key.to_string(),
            line_no: idx + 1,
            value_start: start + sep_end,
            line_end: start + line.len(),
            colon,
            multi_line: opened.is_some(),
        });
        if let Some(q) = opened {
            open = Some((q, out.len() - 1));
        }
    }

    match open {
        Some((_, i)) => Err(EnvParseError::UnterminatedQuote {
            key: out[i].key.clone(),
            line: out[i].line_no,
        }),
        None => Ok(out),
    }
}

/// Match `^\s*(export\s+)?KEY\s*[=:]` at the start of `line`, `KEY` being
/// `[A-Za-z_][A-Za-z0-9_.-]*`. Returns the key, the byte offset just past the
/// separator, and whether the separator was `:`.
fn match_assignment(line: &str) -> Option<(&str, usize, bool)> {
    let ws = |c: char| c.is_ascii_whitespace();
    let lead = line.len() - line.trim_start_matches(ws).len();

    // `export KEY=` first; `export=` and `export:` assign a key named
    // `export`, which the second attempt finds.
    if let Some(after) = line[lead..].strip_prefix("export") {
        let gap = after.len() - after.trim_start_matches(ws).len();
        if gap > 0
            && let Some(m) = match_key_and_separator(line, lead + "export".len() + gap)
        {
            return Some(m);
        }
    }
    match_key_and_separator(line, lead)
}

/// Match `KEY\s*[=:]` at byte offset `at` of `line`.
fn match_key_and_separator(line: &str, at: usize) -> Option<(&str, usize, bool)> {
    let tail = &line[at..];
    let mut chars = tail.char_indices();
    let (_, first) = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    let key_len = chars
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
        .map_or(tail.len(), |(i, _)| i);
    let after_key = &tail[key_len..];
    let after_ws = after_key.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let sep = after_ws.chars().next()?;
    if !matches!(sep, '=' | ':') {
        return None;
    }
    let sep_end = at + key_len + (after_key.len() - after_ws.len()) + 1;
    Some((&tail[..key_len], sep_end, sep == ':'))
}

/// Whether `text` contains the closing `quote`. Inside double quotes an
/// escaped backslash or escaped `"` does not close.
fn closes(quote: char, text: &str) -> bool {
    if quote == '"' {
        text.replace("\\\\", "").replace("\\\"", "").contains('"')
    } else {
        text.contains(quote)
    }
}

/// The key names `content` assigns, in file order.
///
/// # Errors
///
/// [`EnvParseError`] for a quoted value that never closes: where its
/// continuation ends is unknowable, so so is every key after it.
pub fn env_keys(content: &str) -> std::result::Result<Vec<String>, EnvParseError> {
    Ok(parse_env_assignments(content)?
        .into_iter()
        .map(|a| a.key)
        .collect())
}

/// Where a key's new assignment goes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum EnvSlot {
    /// Replace the value of the one existing assignment: the bytes in this
    /// range (from just past the separator to the end of its line).
    Replace(Range<usize>),
    /// Append a new assignment at the end of the file.
    Append,
}

/// Find where `key` is set in env file `content` (at `path`, for messages).
///
/// # Errors
///
/// [`HlError::InvalidInput`], refusing rather than guessing, when the file
/// has a quoted value that never closes, assigns any key more than once (the
/// target included — which one compose uses is not this tool's call), or
/// sets `key` with `KEY: value` syntax or with a value spanning several lines.
fn locate_env_key(path: &str, content: &str, key: &EnvKey) -> Result<EnvSlot> {
    let refuse = |why: String| HlError::InvalidInput {
        message: format!("cannot set {key} in {path}: {why}; edit the file on the node"),
    };
    // The transport decodes output lossily, so a byte that is not valid UTF-8
    // reads as U+FFFD, and writing the file back would replace it for good
    // in every line this edit does not touch.
    if content.contains('\u{FFFD}') {
        return Err(refuse(
            "it holds bytes that are not valid UTF-8, which a rewrite would corrupt".to_string(),
        ));
    }
    let assignments = parse_env_assignments(content).map_err(|e| refuse(e.to_string()))?;

    let mut seen = std::collections::BTreeMap::<&str, usize>::new();
    for a in &assignments {
        *seen.entry(&a.key).or_default() += 1;
    }
    let repeated: Vec<&str> = seen
        .iter()
        .filter(|(_, n)| **n > 1)
        .map(|(k, _)| *k)
        .collect();
    if !repeated.is_empty() {
        return Err(refuse(format!(
            "the file assigns {} more than once",
            repeated.join(", ")
        )));
    }

    let Some(target) = assignments.iter().find(|a| a.key == key.as_str()) else {
        return Ok(EnvSlot::Append);
    };
    if target.colon {
        return Err(refuse(format!(
            "line {} uses `{key}: value` syntax",
            target.line_no
        )));
    }
    if target.multi_line {
        return Err(refuse(format!(
            "its value on line {} spans several lines",
            target.line_no
        )));
    }
    Ok(EnvSlot::Replace(target.value_start..target.line_end))
}

/// Refuse a value that cannot be written as a single-quoted env value.
///
/// Single quotes make every other byte literal (`$` included), so the only
/// values refused are those single quotes cannot hold on one line, and an
/// empty one. The message never carries the value.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for an empty value or one containing `'`, `\`,
/// NUL, CR or LF.
pub fn check_env_value(key: &EnvKey, value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(HlError::InvalidInput {
            message: format!("the value for {key} is empty"),
        });
    }
    if value.contains(['\'', '\\', '\0', '\r', '\n']) {
        return Err(HlError::InvalidInput {
            message: format!(
                "the value for {key} contains a single quote, backslash, NUL, CR or LF, \
                 which a single-quoted env value cannot hold"
            ),
        });
    }
    Ok(())
}

/// `content` with `key` set to `value` at `slot`, written `'value'`. Every
/// byte outside the slot is unchanged. An appended assignment starts on a new
/// line (one is added when the file does not end with one) and ends with a
/// line ending, `\r\n` when the file already uses them and `\n` otherwise.
fn splice_env_value(
    content: &str,
    slot: &EnvSlot,
    key: &EnvKey,
    value: &SecretValue,
) -> Zeroizing<String> {
    let value = value.expose();
    let mut out = Zeroizing::new(String::with_capacity(
        content.len() + key.as_str().len() + value.len() + 6,
    ));
    match slot {
        EnvSlot::Replace(range) => {
            out.push_str(&content[..range.start]);
            out.push('\'');
            out.push_str(value);
            out.push('\'');
            out.push_str(&content[range.end..]);
        }
        EnvSlot::Append => {
            let eol = if content.contains("\r\n") {
                "\r\n"
            } else {
                "\n"
            };
            out.push_str(content);
            if !content.is_empty() && !content.ends_with('\n') {
                out.push_str(eol);
            }
            out.push_str(key.as_str());
            out.push_str("='");
            out.push_str(value);
            out.push('\'');
            out.push_str(eol);
        }
    }
    out
}

/// The key names env file `name` in secret directory `dir` assigns.
///
/// The file is resolved the way [`secret_target`] resolves one: its real path
/// must still be inside a secret directory and clear the guard. Its content
/// stays in this function.
async fn env_file_keys(
    runner: &dyn SshRunner,
    base: &ResolvedFile,
    dir: &str,
    name: &str,
) -> Result<Vec<String>> {
    validate_secret_name(name)?;
    let (path, exists) =
        real_path(runner, &base.host, &base.user, &format!("{dir}/{name}")).await?;
    let in_secret_dir = path
        .rsplit_once('/')
        .and_then(|(parent, _)| parent.rsplit('/').next())
        == Some(SECRETS_DIR);
    if !in_secret_dir {
        return Err(HlError::Denied {
            message: format!("{dir}/{name} resolves to {path}, outside a secret directory"),
        });
    }
    check_path_in_secret_area(&base.guard, &base.docker_root, &path, Operation::Read)?;
    let file = ResolvedFile {
        path,
        exists,
        redaction: None,
        ..base.clone()
    };
    let content = Zeroizing::new(read_file(runner, &file).await?.content);
    env_keys(&content).map_err(|e| HlError::InvalidInput {
        message: format!("{}: {e}", file.path),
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

    #[test]
    fn secret_directory_is_denied_at_any_depth() {
        assert!(read_denied("/fast/docker/data/authentik/secrets/pg-pass").is_some());
        assert!(read_denied("/fast/docker/data/app/secrets/nested/token").is_some());
    }

    #[test]
    fn snapshot_directories_are_denied_at_any_depth() {
        for p in [
            "/fast/docker/data/authelia/.zfs/snapshot/pre-x/config/configuration.yml",
            "/fast/docker/data/authelia/.zfs",
            "/fast/docker/data/app/.ZFS/snapshot/s/compose.yaml",
            "/data/app/.snapshots/12/snapshot/config.yml",
            "/data/app/.snapshots",
        ] {
            assert!(read_denied(p).is_some(), "{p}");
        }
        // Only whole components: a file merely named like one is ordinary.
        assert!(read_denied("/fast/docker/data/app/my.zfs").is_none());
        assert!(read_denied("/fast/docker/data/app/.snapshots.yml").is_none());
    }

    #[test]
    fn ordinary_config_is_allowed() {
        assert!(read_denied("/fast/docker/data/traefik/compose.yaml").is_none());
        assert!(read_denied("/fast/docker/data/traefik/.env").is_none());
        assert!(read_denied("/fast/docker/data/homepage/services.yaml").is_none());
    }

    #[test]
    fn well_known_secret_files_are_denied_outside_the_secret_dir() {
        // Traefik's ACME store holds private keys and lives beside the config.
        assert!(read_denied("/fast/docker/data/traefik/acme.json").is_some());
        assert!(read_denied("/fast/docker/data/app/.htpasswd").is_some());
    }

    #[test]
    fn key_material_is_denied_by_name_and_extension() {
        assert!(read_denied("/fast/docker/data/app/tls/server.key").is_some());
        assert!(read_denied("/fast/docker/data/app/tls/fullchain.pem").is_some());
        assert!(read_denied("/fast/docker/data/app/ssh/id_ed25519").is_some());
        // A near-miss must not be swept up: `.keys` is not `.key`.
        assert!(read_denied("/fast/docker/data/app/authorized.keys").is_none());
    }

    #[test]
    fn a_directory_merely_named_like_a_secret_file_is_not_matched() {
        // Matching is on the final component, so a directory called `keys`
        // does not hide everything beneath it.
        assert!(read_denied("/fast/docker/data/app/keys/readme.md").is_none());
    }

    #[test]
    fn secrets_dir_is_built_from_the_service_directory() {
        assert_eq!(
            secrets_dir("/fast/docker/data/authentik"),
            "/fast/docker/data/authentik/secrets"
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
DATA_DIR=/fast/docker/data/app/config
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

    fn key(s: &str) -> EnvKey {
        EnvKey::parse(s).expect("valid key")
    }

    fn set(content: &str, k: &str, value: &str) -> Result<String> {
        let k = key(k);
        let slot = locate_env_key("/srv/app/secrets/app.env", content, &k)?;
        check_env_value(&k, value)?;
        let out = splice_env_value(content, &slot, &k, &SecretValue::new(value.to_string()));
        Ok(out.as_str().to_string())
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
                matches!(EnvKey::parse(k), Err(HlError::InvalidInput { .. })),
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
        let cfg = Config::with_data_root(std::path::Path::new("/nonexistent"));
        let op_ref = OpRef::parse("op://vault/item/field").unwrap();
        let resolver = OpResolver::new("token".to_string())
            .with_program(std::path::Path::new("/nonexistent/op"));
        let err = secret_set(
            &mock,
            &inv,
            &cfg,
            "myapp",
            Some("charlie"),
            "app.env",
            None,
            &op_ref,
            &resolver,
            SecretTransform::None,
            None,
            None,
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
COLON: y
not an assignment
DOTTED.KEY-1=z
export=literal-key-named-export
";
        assert_eq!(
            env_keys(env).unwrap(),
            [
                "API_TOKEN",
                "INDENTED",
                "SPACED",
                "COLON",
                "DOTTED.KEY-1",
                "export"
            ]
        );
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
    fn a_file_with_non_utf8_bytes_is_refused() {
        let m = refused(set("A=\u{FFFD}\nB=2\n", "B", "v"));
        assert!(m.contains("not valid UTF-8"), "{m}");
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
    fn withheld_digests_replace_only_a_content_mismatch() {
        let before = "A=1\n";
        let stale = HlError::StaleRead {
            message: "changed".into(),
            expected: crate::files::model::content_hash(before),
            actual: crate::files::model::content_hash("A=2\n"),
        };
        match withhold_content_digests(stale, Some(before)) {
            HlError::StaleRead {
                expected, actual, ..
            } => {
                assert_eq!(expected, WITHHELD_DIGEST);
                assert_eq!(actual, WITHHELD_DIGEST);
            }
            e => panic!("{e:?}"),
        }
        let presence = HlError::StaleRead {
            message: "created".into(),
            expected: "absent".into(),
            actual: "present".into(),
        };
        match withhold_content_digests(presence, None) {
            HlError::StaleRead { expected, .. } => assert_eq!(expected, "absent"),
            e => panic!("{e:?}"),
        }
    }
}
