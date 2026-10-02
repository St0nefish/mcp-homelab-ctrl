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

use crate::config::Config;
use crate::error::{HlError, Result};
use crate::files::apply::{Precondition, commit};
use crate::files::attrs::{AttrRequest, AttrWarning, Group, Mode, Owner};
use crate::files::model::{SecretEntry, SecretListResult, SecretSetResult};
use crate::files::target::{
    FileSelector, ResolvedFile, check_path_in_secret_area, resolve_dir, resolve_file_in_secret_area,
};
use crate::frag;
use crate::fs::guard::Operation;
use crate::inventory::Inventory;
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
/// of a low-entropy secret is a guessing oracle. A service with no secret
/// directory lists as empty rather than failing, since "none yet" is an
/// ordinary state.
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

    let mut secrets = Vec::new();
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
        secrets.push(SecretEntry {
            name: name.to_string(),
            exists: true,
            size: size.parse().unwrap_or(0),
            // `%T@` is a float; the fractional part is noise here.
            mtime: mtime.split('.').next().unwrap_or("0").parse().unwrap_or(0),
        });
    }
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

/// A secret written by [`secret_set`] or [`secret_create`].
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
#[allow(clippy::too_many_arguments)]
pub async fn secret_set(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    name: &str,
    op_ref: &OpRef,
    resolver: &OpResolver,
    transform: SecretTransform,
    owner: Option<&Owner>,
    group: Option<&Group>,
) -> Result<SecretWritten> {
    let resolved = secret_target(runner, inv, cfg, service, node, name).await?;

    // Resolve only after the destination is settled, so an approval prompt is
    // never spent on a write that was going to fail anyway.
    let value = transform.apply(resolver.fetch(op_ref).await?)?;
    store_secret(runner, resolved, name, &value, owner, group).await
}

/// Write `value` as a **new** secret `name` of `service`, with the same
/// placement, ownership and mode as [`secret_set`]. The value comes from the
/// caller rather than the resolver — a secret moved out of a config file.
///
/// # Errors
///
/// [`HlError::InvalidInput`] when a secret of that name already exists: it
/// is never overwritten, since whatever reads it would silently change.
#[allow(clippy::too_many_arguments)]
pub async fn secret_create(
    runner: &dyn SshRunner,
    inv: &Inventory,
    cfg: &Config,
    service: &str,
    node: Option<&str>,
    name: &str,
    value: &SecretValue,
) -> Result<SecretWritten> {
    let resolved = secret_target(runner, inv, cfg, service, node, name).await?;
    if resolved.exists {
        return Err(HlError::InvalidInput {
            message: format!(
                "secret {name:?} already exists at {}; choose another name",
                resolved.path
            ),
        });
    }
    store_secret(runner, resolved, name, value, None, None).await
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
