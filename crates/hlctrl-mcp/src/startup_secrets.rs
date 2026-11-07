//! Secrets the server fetches from 1Password once, at startup.
//!
//! A deployment that does not want standing secret files in the container sets
//! `<VAR>_OP_REF=op://vault/item/field` instead of `<VAR>` or `<VAR>_FILE`, and
//! the one credential it does mount is the service-account token
//! (`HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN`, usually as `_FILE`). This module
//! reads those references, fetches each with [`OpResolver`] before anything
//! else starts, and hands the values to the code that would otherwise have read
//! the environment.
//!
//! | Reference variable | Replaces |
//! |---|---|
//! | `HL_STATE_TOKEN_OP_REF` | `HL_STATE_TOKEN` / `_FILE` |
//! | `HL_CONFIG_TOKEN_OP_REF` | `HL_CONFIG_TOKEN` / `_FILE` |
//! | `HL_CONFIG_WEBHOOK_SECRET_OP_REF` | `HL_CONFIG_WEBHOOK_SECRET` / `_FILE` |
//! | `HL_STATE_WEBHOOK_SECRET_OP_REF` | `HL_STATE_WEBHOOK_SECRET` / `_FILE` |
//! | `SSH_IDENTITY_OP_REF` | `SSH_IDENTITY_FILE` |
//!
//! Rules, each with a test below:
//!
//! - **One source per secret.** A reference together with the plain variable,
//!   its `_FILE` form, or (for the key) `SSH_IDENTITY_FILE` is a startup error,
//!   the same rule `VAR` and `VAR_FILE` already follow.
//! - **Fail closed.** A reference that does not parse, a missing token, or a
//!   fetch that still fails after the bounded retries stops the server. There
//!   is no cache and no fallback to another source.
//! - **The SSH key is a file, and only ever on RAM.** `ssh` reads its identity
//!   from a path, so the key is written 0600 into a 0700 directory under
//!   [`SECRET_DIR_VAR`] (default `/dev/shm`). The directory must be tmpfs or
//!   ramfs; anything else is refused, so the key never reaches a disk layer or
//!   a snapshot.
//! - **Values never reach the process environment**, and no error carries a
//!   reference's value, `op`'s stderr, or the reference itself — only the name
//!   of the variable that was being resolved.
//!
//! `homelab_secret_set` (resolving `op://` pointers an operator supplies per
//! call) is a different class and does not pass through here.

use std::collections::HashMap;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use hlctrl_core::error::HlError;
use hlctrl_core::resolver::{OpRef, SecretValue, op_cli::OpResolver};
use tracing::{info, warn};

/// Where the key directory is made. Must be RAM-backed.
pub const SECRET_DIR_VAR: &str = "HOMELAB_MCP_SECRET_DIR";

/// The default for [`SECRET_DIR_VAR`]: Docker mounts `/dev/shm` as tmpfs.
pub const DEFAULT_SECRET_DIR: &str = "/dev/shm";

/// The variable holding the reference of the SSH identity.
pub const SSH_IDENTITY_OP_REF_VAR: &str = "SSH_IDENTITY_OP_REF";

/// The path variable `SSH_IDENTITY_OP_REF` replaces.
const SSH_IDENTITY_FILE_VAR: &str = "SSH_IDENTITY_FILE";

/// Secret-valued variables that may be given as `<VAR>_OP_REF`.
pub const OP_REF_VARS: [&str; 4] = [
    "HL_STATE_TOKEN",
    "HL_CONFIG_TOKEN",
    "HL_CONFIG_WEBHOOK_SECRET",
    "HL_STATE_WEBHOOK_SECRET",
];

/// Name of the directory made under the secret directory.
const KEY_DIR_NAME: &str = "hlctrl-mcp-secrets";

/// Name of the key file inside it.
const KEY_FILE_NAME: &str = "ssh-identity";

/// `statfs` `f_type` of tmpfs and ramfs.
const TMPFS_MAGIC: i128 = 0x0102_1994;
const RAMFS_MAGIC: i128 = 0x8584_58f6;

/// The name of the `<VAR>_OP_REF` variable for `var`.
fn ref_var(var: &str) -> String {
    format!("{var}_OP_REF")
}

/// Bounded retries for a fetch that failed in a way that may pass.
#[derive(Clone, Copy, Debug)]
pub struct Retry {
    /// Total tries, the first included.
    pub attempts: u32,
    /// Wait before the second try; doubled for each one after.
    pub backoff: Duration,
}

impl Default for Retry {
    fn default() -> Self {
        Self {
            attempts: 3,
            backoff: Duration::from_secs(1),
        }
    }
}

/// What the environment asks to be fetched.
#[derive(Debug, Default)]
pub struct Plan {
    values: Vec<(&'static str, OpRef)>,
    ssh_identity: Option<OpRef>,
}

/// A non-blank variable from `get`: blank counts as unset, as it does for the
/// plain and `_FILE` forms.
fn present(get: &impl Fn(&str) -> Option<String>, var: &str) -> Option<String> {
    get(var).filter(|v| !v.trim().is_empty())
}

/// Parse `var`'s reference. The error names the variable and nothing the
/// user typed: a reference is not a secret, but the rule "no reference in an
/// error" keeps this path uniform with the fetch errors.
fn parse_ref(var: &str, raw: &str) -> anyhow::Result<OpRef> {
    OpRef::parse(raw.trim())
        .map_err(|_| anyhow::anyhow!("{var} is not a valid op://vault/item/field reference"))
}

impl Plan {
    /// Read the references from `get` (the process environment in production).
    ///
    /// # Errors
    ///
    /// A reference given together with another source for the same secret, or
    /// one that does not parse.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let mut plan = Self::default();

        for var in OP_REF_VARS {
            let name = ref_var(var);
            let Some(raw) = present(&get, &name) else {
                continue;
            };
            let file = format!("{var}_FILE");
            for other in [var, file.as_str()] {
                if present(&get, other).is_some() {
                    bail!("{name} and {other} are both set; give each secret in one form only");
                }
            }
            plan.values.push((var, parse_ref(&name, &raw)?));
        }

        if let Some(raw) = present(&get, SSH_IDENTITY_OP_REF_VAR) {
            if present(&get, SSH_IDENTITY_FILE_VAR).is_some() {
                bail!(
                    "{SSH_IDENTITY_OP_REF_VAR} and {SSH_IDENTITY_FILE_VAR} are both set; \
                     give the SSH identity in one form only"
                );
            }
            plan.ssh_identity = Some(parse_ref(SSH_IDENTITY_OP_REF_VAR, &raw)?);
        }

        Ok(plan)
    }

    /// Nothing is to be fetched.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty() && self.ssh_identity.is_none()
    }

    /// Fetch everything in the plan.
    ///
    /// `secret_dir` is where the SSH key's directory is made when the plan has
    /// one; it must be RAM-backed.
    ///
    /// # Errors
    ///
    /// The first fetch that fails for good, a value that is blank, or a key
    /// that cannot be written to RAM. The error names the variable only.
    pub async fn fetch(
        self,
        resolver: &OpResolver,
        secret_dir: &Path,
        retry: Retry,
    ) -> anyhow::Result<Fetched> {
        let mut fetched = Fetched::default();

        for (var, op_ref) in self.values {
            let value = fetch_one(resolver, &ref_var(var), &op_ref, retry).await?;
            if value.expose().trim().is_empty() {
                bail!("{} resolved to an empty value", ref_var(var));
            }
            fetched.values.insert(var, value);
        }

        if let Some(op_ref) = self.ssh_identity {
            let key = fetch_one(resolver, SSH_IDENTITY_OP_REF_VAR, &op_ref, retry).await?;
            let path = write_key(secret_dir, &key)
                .with_context(|| format!("{SSH_IDENTITY_OP_REF_VAR}: could not place the key"))?;
            fetched.identity_file = Some(path);
        }

        info!(
            secrets = fetched.values.len(),
            ssh_identity = fetched.identity_file.is_some(),
            "fetched startup secrets from 1Password"
        );
        Ok(fetched)
    }
}

/// Fetch one reference, retrying only what may pass on its own.
///
/// `op` exits 1 for every failure and the resolver classifies only the
/// authentication case, so "not found" and "network down" arrive alike as
/// [`HlError::SecretBackendFailed`]; both are retried a few times, which
/// delays a permanent failure by seconds. A timeout is retried too. A missing
/// or rejected token ([`HlError::SecretBackendUnavailable`]) or a reference
/// `op` refuses ([`HlError::InvalidInput`]) cannot improve and is not.
async fn fetch_one(
    resolver: &OpResolver,
    name: &str,
    op_ref: &OpRef,
    retry: Retry,
) -> anyhow::Result<SecretValue> {
    let attempts = retry.attempts.max(1);
    let mut wait = retry.backoff;
    for attempt in 1..=attempts {
        match resolver.fetch(op_ref).await {
            Ok(value) => return Ok(value),
            Err(
                e @ (HlError::SecretBackendFailed { .. } | HlError::SecretBackendTimeout { .. }),
            ) if attempt < attempts => {
                warn!(variable = name, attempt, error = %e, "1Password fetch failed, retrying");
                tokio::time::sleep(wait).await;
                wait = wait.saturating_mul(2);
            }
            // The typed error stays the source; only the variable is added.
            Err(e) => {
                return Err(anyhow::Error::new(e)
                    .context(format!("{name}: fetching from 1Password failed")));
            }
        }
    }
    unreachable!("the last attempt returns or bails")
}

/// The values fetched, by the variable they stand in for.
#[derive(Default)]
pub struct Fetched {
    values: HashMap<&'static str, SecretValue>,
    /// The materialised SSH key, to be used as `SSH_IDENTITY_FILE`.
    pub identity_file: Option<PathBuf>,
}

impl std::fmt::Debug for Fetched {
    /// Never renders a value.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fetched")
            .field("variables", &self.values.keys().collect::<Vec<_>>())
            .field("identity_file", &self.identity_file)
            .finish()
    }
}

impl Fetched {
    /// The fetched value for `var`, or `None` when `var` was not given as a
    /// reference. The value is trimmed: a token or HMAC secret is a *value*
    /// whose surrounding whitespace is noise, the same rule the `_FILE` form
    /// applies.
    pub fn get(&self, var: &str) -> Option<String> {
        self.values.get(var).map(|v| v.expose().trim().to_string())
    }
}

/// Whether `path` is on tmpfs or ramfs.
pub fn is_ram_backed(path: &Path) -> std::io::Result<bool> {
    let fs = rustix::fs::statfs(path)?;
    // `f_type`'s width differs by target; `i128` holds all of them.
    let kind = i128::from(fs.f_type);
    Ok(kind == TMPFS_MAGIC || kind == RAMFS_MAGIC)
}

/// Write `key` to `<base>/hlctrl-mcp-secrets/ssh-identity` and return the path.
///
/// `base` must be RAM-backed. The directory is made 0700 and verified to be a
/// real directory of this uid; any key a previous run left in it is removed;
/// the file is created 0600 with `O_EXCL|O_NOFOLLOW`. A trailing newline is
/// ensured: `op read --no-newline` returns the field as stored, and OpenSSH
/// refuses a private key that does not end in one.
fn write_key(base: &Path, key: &SecretValue) -> anyhow::Result<PathBuf> {
    if !is_ram_backed(base).with_context(|| format!("cannot inspect {}", base.display()))? {
        bail!(
            "{} is not tmpfs or ramfs; the SSH key is only ever written to RAM \
             (set {SECRET_DIR_VAR} to a tmpfs directory)",
            base.display()
        );
    }

    let dir = base.join(KEY_DIR_NAME);
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).with_context(|| format!("cannot create {}", dir.display())),
    }
    let meta = std::fs::symlink_metadata(&dir)?;
    let euid = rustix::process::geteuid().as_raw();
    if !meta.is_dir() || meta.file_type().is_symlink() {
        bail!("{} is not a directory", dir.display());
    }
    if meta.uid() != euid || meta.mode() & 0o077 != 0 {
        bail!(
            "{} must be a directory of this user with mode 0700",
            dir.display()
        );
    }

    let path = dir.join(KEY_FILE_NAME);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("cannot replace {}", path.display())),
    }

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&path)
        .with_context(|| format!("cannot create {}", path.display()))?;

    let text = key.expose();
    let written = file.write_all(text.as_bytes()).and_then(|()| {
        if text.ends_with('\n') {
            Ok(())
        } else {
            file.write_all(b"\n")
        }
    });
    if let Err(e) = written {
        // Never leave a half-written key behind.
        let _ = std::fs::remove_file(&path);
        return Err(e).with_context(|| format!("cannot write {}", path.display()));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env_of(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |name| map.get(name).cloned()
    }

    const REF: &str = "op://vault/gitea/state-token";

    // ---- the plan: one source per secret, parsed references ---------------

    #[test]
    fn no_references_is_an_empty_plan() {
        let plan = Plan::from_lookup(env_of(&[("HL_STATE_TOKEN", "t")])).unwrap();
        assert!(plan.is_empty());
    }

    #[test]
    fn every_reference_variable_is_read() {
        let vars: Vec<(String, &str)> = OP_REF_VARS
            .iter()
            .map(|v| (ref_var(v), REF))
            .chain([(SSH_IDENTITY_OP_REF_VAR.to_string(), REF)])
            .collect();
        let pairs: Vec<(&str, &str)> = vars.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        let plan = Plan::from_lookup(env_of(&pairs)).unwrap();
        assert_eq!(plan.values.len(), OP_REF_VARS.len());
        assert!(plan.ssh_identity.is_some());
    }

    #[test]
    fn a_reference_with_the_plain_variable_is_refused() {
        let err = Plan::from_lookup(env_of(&[
            ("HL_STATE_TOKEN_OP_REF", REF),
            ("HL_STATE_TOKEN", "t"),
        ]))
        .unwrap_err();
        assert!(err.to_string().contains("HL_STATE_TOKEN_OP_REF"), "{err}");
        assert!(err.to_string().contains("both set"), "{err}");
    }

    #[test]
    fn a_reference_with_the_file_form_is_refused() {
        let err = Plan::from_lookup(env_of(&[
            ("HL_CONFIG_WEBHOOK_SECRET_OP_REF", REF),
            ("HL_CONFIG_WEBHOOK_SECRET_FILE", "/run/secrets/x"),
        ]))
        .unwrap_err();
        assert!(err.to_string().contains("both set"), "{err}");
    }

    #[test]
    fn the_ssh_reference_with_ssh_identity_file_is_refused() {
        let err = Plan::from_lookup(env_of(&[
            (SSH_IDENTITY_OP_REF_VAR, REF),
            ("SSH_IDENTITY_FILE", "/run/secrets/key"),
        ]))
        .unwrap_err();
        assert!(err.to_string().contains("SSH_IDENTITY_FILE"), "{err}");
    }

    #[test]
    fn blank_variables_count_as_unset() {
        let plan = Plan::from_lookup(env_of(&[
            ("HL_STATE_TOKEN_OP_REF", REF),
            ("HL_STATE_TOKEN", "  "),
            ("HL_STATE_TOKEN_FILE", ""),
            ("HL_CONFIG_TOKEN_OP_REF", " "),
        ]))
        .unwrap();
        assert_eq!(plan.values.len(), 1);
    }

    #[test]
    fn a_malformed_reference_is_refused_without_echoing_it() {
        for bad in ["not-a-reference", "op://v/i", "op://v/../f", "op://v/i/*"] {
            let err = Plan::from_lookup(env_of(&[("HL_STATE_TOKEN_OP_REF", bad)])).unwrap_err();
            let text = err.to_string();
            assert!(text.contains("HL_STATE_TOKEN_OP_REF"), "{text}");
            assert!(!text.contains(bad), "echoed the reference: {text}");
        }
    }

    // ---- fetching, against a stub `op` ------------------------------------

    /// Writes an executable stub that runs `body`; see the same helper in
    /// `hlctrl_core::resolver::op_cli` for why a shell writes the file.
    #[allow(
        clippy::disallowed_methods,
        reason = "a test fixture writer, not an operation's child"
    )]
    fn script_stub(dir: &Path, body: &str) -> PathBuf {
        let path = dir.join("op-stub");
        let status = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(r#"printf '#!/bin/sh\n%s\n' "$1" > "$2" && chmod 755 "$2""#)
            .arg("sh")
            .arg(body)
            .arg(&path)
            .status()
            .expect("spawn the stub writer");
        assert!(status.success(), "writing {path:?} failed: {status}");
        path
    }

    fn resolver(stub: &Path) -> OpResolver {
        OpResolver::new("ops_token".to_string()).with_program(stub)
    }

    const FAST: Retry = Retry {
        attempts: 3,
        backoff: Duration::from_millis(1),
    };

    fn plan_for(vars: &[(&str, &str)]) -> Plan {
        Plan::from_lookup(env_of(vars)).unwrap()
    }

    /// A tmpfs directory for key tests, or `None` where `/dev/shm` is absent.
    fn shm() -> Option<tempfile::TempDir> {
        let base = Path::new("/dev/shm");
        if !base.is_dir() || !is_ram_backed(base).unwrap_or(false) {
            return None;
        }
        Some(tempfile::tempdir_in(base).expect("tempdir in /dev/shm"))
    }

    #[tokio::test]
    async fn values_are_fetched_by_reference_and_trimmed() {
        let dir = tempfile::tempdir().unwrap();
        // The reference is argv[4]; answer with a value that has padding.
        let stub = script_stub(
            dir.path(),
            r#"case "$4" in *state-token) printf ' tok-state\n';; *) printf 'hmac';; esac"#,
        );
        let plan = plan_for(&[
            ("HL_STATE_TOKEN_OP_REF", REF),
            (
                "HL_CONFIG_WEBHOOK_SECRET_OP_REF",
                "op://vault/gitea/webhook",
            ),
        ]);
        let fetched = plan
            .fetch(&resolver(&stub), dir.path(), FAST)
            .await
            .unwrap();
        assert_eq!(fetched.get("HL_STATE_TOKEN").as_deref(), Some("tok-state"));
        assert_eq!(
            fetched.get("HL_CONFIG_WEBHOOK_SECRET").as_deref(),
            Some("hmac")
        );
        assert_eq!(fetched.get("HL_CONFIG_TOKEN"), None);
        assert!(fetched.identity_file.is_none());
    }

    #[tokio::test]
    async fn a_blank_value_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let stub = script_stub(dir.path(), r#"printf '  \n'"#);
        let err = plan_for(&[("HL_STATE_TOKEN_OP_REF", REF)])
            .fetch(&resolver(&stub), dir.path(), FAST)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("empty value"), "{err}");
    }

    #[tokio::test]
    async fn a_transient_failure_is_retried() {
        let dir = tempfile::tempdir().unwrap();
        let count = dir.path().join("count");
        let stub = script_stub(
            dir.path(),
            &format!(
                r#"n=$(cat {c} 2>/dev/null || echo 0); n=$((n+1)); echo $n > {c}; if [ $n -lt 3 ]; then echo 'dial tcp: timeout' >&2; exit 1; fi; printf 'ok'"#,
                c = count.display()
            ),
        );
        let fetched = plan_for(&[("HL_STATE_TOKEN_OP_REF", REF)])
            .fetch(&resolver(&stub), dir.path(), FAST)
            .await
            .unwrap();
        assert_eq!(fetched.get("HL_STATE_TOKEN").as_deref(), Some("ok"));
        assert_eq!(std::fs::read_to_string(&count).unwrap().trim(), "3");
    }

    #[tokio::test]
    async fn a_failure_that_persists_stops_after_the_attempts_and_leaks_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let count = dir.path().join("count");
        let stub = script_stub(
            dir.path(),
            &format!(
                r#"echo x >> {c}; echo "could not read secret '$4': nope" >&2; exit 1"#,
                c = count.display()
            ),
        );
        let err = plan_for(&[("HL_STATE_TOKEN_OP_REF", REF)])
            .fetch(&resolver(&stub), dir.path(), FAST)
            .await
            .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("HL_STATE_TOKEN_OP_REF"), "{text}");
        assert!(!text.contains("op://"), "leaked the reference: {text}");
        assert!(!text.contains("nope"), "leaked op's stderr: {text}");
        assert_eq!(std::fs::read_to_string(&count).unwrap().lines().count(), 3);
    }

    #[tokio::test]
    async fn a_rejected_token_is_not_retried() {
        let dir = tempfile::tempdir().unwrap();
        let count = dir.path().join("count");
        let stub = script_stub(
            dir.path(),
            &format!(
                r#"echo x >> {c}; echo 'error initializing client: bad token' >&2; exit 1"#,
                c = count.display()
            ),
        );
        let err = plan_for(&[("HL_STATE_TOKEN_OP_REF", REF)])
            .fetch(&resolver(&stub), dir.path(), FAST)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("HL_STATE_TOKEN_OP_REF"), "{err}");
        // The typed error is still there for a caller that wants it.
        assert!(
            matches!(
                err.downcast_ref::<HlError>(),
                Some(HlError::SecretBackendUnavailable { .. })
            ),
            "{err:?}"
        );
        assert_eq!(std::fs::read_to_string(&count).unwrap().lines().count(), 1);
    }

    #[tokio::test]
    async fn the_ssh_key_is_written_to_ram_with_a_trailing_newline() {
        let Some(shm) = shm() else {
            eprintln!("skipped: /dev/shm is not tmpfs here");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        // `--no-newline`: the stored field has no final newline.
        let stub = script_stub(
            dir.path(),
            r#"printf -- '-----BEGIN KEY-----\nabc\n-----END KEY-----'"#,
        );
        let fetched = plan_for(&[(SSH_IDENTITY_OP_REF_VAR, REF)])
            .fetch(&resolver(&stub), shm.path(), FAST)
            .await
            .unwrap();
        let path = fetched.identity_file.expect("a key path");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "-----BEGIN KEY-----\nabc\n-----END KEY-----\n"
        );
        let file_mode = std::fs::metadata(&path).unwrap().mode() & 0o777;
        let dir_mode = std::fs::metadata(path.parent().unwrap()).unwrap().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
        assert_eq!(dir_mode, 0o700);
    }

    #[tokio::test]
    async fn a_key_that_already_ends_in_a_newline_gets_no_second_one() {
        let Some(shm) = shm() else { return };
        let dir = tempfile::tempdir().unwrap();
        let stub = script_stub(dir.path(), r#"printf 'k\n'"#);
        let fetched = plan_for(&[(SSH_IDENTITY_OP_REF_VAR, REF)])
            .fetch(&resolver(&stub), shm.path(), FAST)
            .await
            .unwrap();
        let path = fetched.identity_file.unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), "k\n");
    }

    #[tokio::test]
    async fn a_key_from_a_previous_run_is_replaced() {
        let Some(shm) = shm() else { return };
        let dir = tempfile::tempdir().unwrap();
        let stub = script_stub(dir.path(), r#"printf 'new'"#);
        for _ in 0..2 {
            let fetched = plan_for(&[(SSH_IDENTITY_OP_REF_VAR, REF)])
                .fetch(&resolver(&stub), shm.path(), FAST)
                .await
                .unwrap();
            assert_eq!(
                std::fs::read_to_string(fetched.identity_file.unwrap()).unwrap(),
                "new\n"
            );
        }
    }

    #[tokio::test]
    async fn a_directory_that_is_not_ram_is_refused_and_nothing_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let stub = script_stub(dir.path(), r#"printf 'k'"#);
        // `/proc` is real, readable and never tmpfs.
        let err = plan_for(&[(SSH_IDENTITY_OP_REF_VAR, REF)])
            .fetch(&resolver(&stub), Path::new("/proc"), FAST)
            .await
            .unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("tmpfs"), "{text}");
        assert!(!Path::new("/proc").join(KEY_DIR_NAME).exists());
    }

    #[test]
    fn ram_backing_is_detected() {
        assert!(!is_ram_backed(Path::new("/proc")).unwrap());
    }

    #[test]
    fn fetched_never_renders_a_value() {
        let mut f = Fetched::default();
        f.values
            .insert("HL_STATE_TOKEN", SecretValue::new("s3cret".to_string()));
        let shown = format!("{f:?}");
        assert!(shown.contains("HL_STATE_TOKEN"));
        assert!(!shown.contains("s3cret"), "{shown}");
    }
}
