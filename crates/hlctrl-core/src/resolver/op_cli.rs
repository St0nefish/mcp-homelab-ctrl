//! Resolves `op://` references with the 1Password CLI, authenticated by a
//! service-account token.
//!
//! This replaces the reverse-SSH tunnel to the operator's `secrets-agent`
//! daemon: the server now holds a scoped 1Password credential of its own and
//! resolves references without a workstation in the loop. See
//! `docs/decisions/service-account-secrets-and-client-approval.md` §2.
//!
//! The `op` child runs with a cleared environment: `PATH`, `HOME`, the token
//! and the proxy / CA variables in `NETWORK_ENV`, nothing else. Three further properties are load-bearing and each has
//! a test below:
//!
//! 1. **argv, never a shell string.** [`tokio::process::Command`] execs
//!    directly — there is no `sh -c`, so shell metacharacters in a reference
//!    have nothing to escape from and the remote-command-construction rules of
//!    `CLAUDE.md` do not apply. A change that routes this through a shell
//!    reintroduces that entire class of bug.
//! 2. **`--no-newline`, and nothing is stripped.** `op read` appends a newline
//!    unless told not to. With the flag, the child's stdout *is* the value,
//!    byte for byte. Stripping a line ending on top of it would delete a byte
//!    the secret owns — every PEM key and certificate ends with a newline —
//!    so the two are mutually exclusive and only the flag is used.
//! 3. **stderr is classified, never forwarded.** `op` echoes the reference
//!    back in its error text (`could not read secret 'op://v/i/f': …`), and it
//!    exits `1` for every failure, so classification keys on stderr content
//!    and the raw text never reaches a caller.

use std::ffi::OsString;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::process::Command;
use zeroize::Zeroizing;

use super::{OpRef, SecretValue};
use crate::error::{HlError, Result};

/// Default wall-clock bound on one `op read`.
///
/// The tunnel this replaces allowed 120s because an uncached fetch blocked on
/// a human approving a 1Password prompt. A service account never prompts, so a
/// long timeout would only delay the report of a failure.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);

/// Largest plausible secret, as a guard against an `op` that streams forever.
const MAX_SECRET_BYTES: usize = 1024 * 1024;

/// Resolves `op://` references through the 1Password CLI.
///
/// Holds the service-account token for the life of the server. The token is
/// passed to each child process explicitly and is never placed in this
/// process's own environment, so it does not appear in `/proc/self/environ`
/// or in any environment dump.
pub struct OpResolver {
    token: Zeroizing<String>,
    program: OsString,
    timeout: Duration,
    /// `HOME` for the child, when not the server's own.
    home: Option<OsString>,
}

impl std::fmt::Debug for OpResolver {
    /// Never renders the token.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpResolver")
            .field("token", &"***")
            .field("program", &self.program)
            .field("timeout", &self.timeout)
            .field("home", &self.home)
            .finish()
    }
}

/// Variables that say how to reach the network, not what to authenticate
/// with. `op` is a Go binary that honours them, so a deployment behind a proxy
/// or with a private CA needs them to reach 1Password at all.
const NETWORK_ENV: [&str; 8] = [
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// The [`NETWORK_ENV`] variables the server itself has, to pass on.
fn forwarded_network_env() -> Vec<(&'static str, OsString)> {
    NETWORK_ENV
        .into_iter()
        .filter_map(|name| std::env::var_os(name).map(|v| (name, v)))
        .collect()
}

/// `PATH` for the child: the server's own, else the usual system directories.
/// The child's environment is cleared, so without this `op` would not find
/// the helpers it execs.
fn child_path() -> OsString {
    std::env::var_os("PATH")
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| OsString::from("/usr/local/bin:/usr/bin:/bin"))
}

/// The variable holding the service-account token (or, as `<VAR>_FILE`, the
/// path of a file holding it).
pub const TOKEN_VAR: &str = "HOMELAB_MCP_OP_SERVICE_ACCOUNT_TOKEN";

/// The variable holding the bound on one `op read`, in whole seconds.
pub const TIMEOUT_VAR: &str = "HOMELAB_MCP_OP_TIMEOUT_SECS";

impl OpResolver {
    /// The resolver the environment configures, or `None` when no token is
    /// set. This is what the MCP server and `hlctrl secret-set` both use.
    ///
    /// # Errors
    ///
    /// [`EnvError`](oauth_resource_server::env::EnvError) when the token is
    /// given both ways or its file cannot be used.
    pub fn from_env() -> std::result::Result<Option<Self>, oauth_resource_server::env::EnvError> {
        let token = oauth_resource_server::env::secret_from_env(TOKEN_VAR)?;
        Ok(Self::from_settings(
            token,
            std::env::var(TIMEOUT_VAR).ok().as_deref(),
        ))
    }

    /// [`from_env`](Self::from_env) over an injected variable lookup and file
    /// reader, so every case is testable without touching the process
    /// environment.
    ///
    /// # Errors
    ///
    /// As [`from_env`](Self::from_env).
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
        read_file: impl Fn(&str) -> std::io::Result<String>,
    ) -> std::result::Result<Option<Self>, oauth_resource_server::env::EnvError> {
        let token = oauth_resource_server::env::secret_from_lookup(TOKEN_VAR, &lookup, read_file)?;
        Ok(Self::from_settings(token, lookup(TIMEOUT_VAR).as_deref()))
    }

    /// A resolver for `token` (`None`: no backend), bounded by `timeout_secs`
    /// when that parses as a positive whole number of seconds, else by
    /// [`DEFAULT_TIMEOUT`] (a timeout of 0 would fail every read).
    pub fn from_settings(token: Option<String>, timeout_secs: Option<&str>) -> Option<Self> {
        let timeout = timeout_secs
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|n| *n > 0)
            .map_or(DEFAULT_TIMEOUT, Duration::from_secs);
        token.map(|t| Self::new(t).with_timeout(timeout))
    }

    /// Build a resolver from a service-account token.
    pub fn new(token: String) -> Self {
        Self {
            token: Zeroizing::new(token),
            program: OsString::from("op"),
            timeout: DEFAULT_TIMEOUT,
            home: None,
        }
    }

    /// Run the child with this `HOME` instead of the server's own. It must be
    /// writable: `op` creates `$HOME/.config/op` and fails without it.
    #[cfg(test)]
    fn with_home(mut self, home: impl Into<OsString>) -> Self {
        self.home = Some(home.into());
        self
    }

    /// `HOME` for the child: the override, else the server's own, else the
    /// system temp directory (a writable place for `op`'s config). The
    /// server's `HOME` is unusable when it is unset, empty or `/` (what a uid
    /// with no passwd entry gets), and the temp directory stands in.
    fn child_home(&self) -> OsString {
        self.home
            .clone()
            .unwrap_or_else(|| usable_home_or_temp(std::env::var_os("HOME")))
    }

    /// Override the wall-clock bound on one read.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Override the binary to exec. Exists so tests can point at a stub
    /// without a real 1Password account; production always uses `op` on PATH.
    pub fn with_program(mut self, program: impl Into<OsString>) -> Self {
        self.program = program.into();
        self
    }

    /// Resolve one reference to its value.
    ///
    /// The returned [`SecretValue`] is the child's stdout verbatim. No error
    /// path here carries the plaintext, and none carries `op`'s stderr.
    pub async fn fetch(&self, op_ref: &OpRef) -> Result<SecretValue> {
        let reference = op_ref.to_uri();

        let mut cmd = Command::new(&self.program);
        cmd.arg("read")
            // The value is stdout verbatim; see the module docs.
            .arg("--no-newline")
            // Ends option parsing. `to_uri` always yields a leading `op://`,
            // so a reference cannot be read as a flag, but the separator makes
            // that independent of `to_uri`'s behaviour.
            .arg("--")
            .arg(&reference)
            // The child sees PATH, HOME and the token, nothing else. Nothing
            // the server holds (its other secrets, OAuth settings) reaches
            // `op`, and `OP_CONNECT_HOST` / `OP_CONNECT_TOKEN`, which make the
            // CLI prefer a Connect server over the service-account token, can
            // never be inherited.
            .env_clear()
            .envs(forwarded_network_env())
            .env("PATH", child_path())
            .env("HOME", self.child_home())
            .env("OP_SERVICE_ACCOUNT_TOKEN", self.token.as_str())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // On timeout the future is dropped; this reaps the child with it.
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => HlError::SecretBackendUnavailable {
                message: format!(
                    "the 1Password CLI ({}) is not installed or not on PATH",
                    self.program.to_string_lossy()
                ),
            },
            _ => HlError::SecretBackendUnavailable {
                message: format!("could not start the 1Password CLI: {e}"),
            },
        })?;

        let mut stdout = child.stdout.take().expect("stdout piped");
        let mut stderr = child.stderr.take().expect("stderr piped");

        // Read both pipes concurrently with waiting: a child that fills a pipe
        // buffer while we wait on exit would deadlock.
        let collect = async {
            let mut out = Zeroizing::new(Vec::new());
            let mut err = Vec::new();
            let read_out = async {
                let mut buf = Zeroizing::new(vec![0u8; 8192]);
                loop {
                    let n = stdout.read(&mut buf[..]).await?;
                    if n == 0 {
                        break;
                    }
                    if out.len() + n > MAX_SECRET_BYTES {
                        return Err(std::io::Error::other("secret exceeds the size cap"));
                    }
                    out.extend_from_slice(&buf[..n]);
                }
                Ok::<_, std::io::Error>(())
            };
            let read_err = async {
                stderr.read_to_end(&mut err).await?;
                Ok::<_, std::io::Error>(())
            };
            let (o, e) = tokio::join!(read_out, read_err);
            o?;
            e?;
            let status = child.wait().await?;
            Ok::<_, std::io::Error>((status, out, err))
        };

        let (status, out, err) = match tokio::time::timeout(self.timeout, collect).await {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                return Err(HlError::SecretBackendFailed {
                    message: format!("reading from the 1Password CLI failed: {e}"),
                });
            }
            Err(_) => {
                return Err(HlError::SecretBackendTimeout {
                    message: format!(
                        "the 1Password CLI did not answer within {:.0}s",
                        self.timeout.as_secs_f64()
                    ),
                });
            }
        };

        if !status.success() {
            return Err(classify_failure(&err));
        }

        // `--no-newline` means stdout is the value verbatim. Nothing is
        // stripped here; see the module docs.
        let text = String::from_utf8(out.to_vec()).map_err(|_| HlError::SecretBackendFailed {
            message: "the 1Password CLI returned a value that is not valid UTF-8".to_string(),
        })?;

        Ok(SecretValue::new(text))
    }
}

/// `home` when it names a usable home directory, else the system temp
/// directory. Unset, empty and `/` are not usable: Docker gives a uid without
/// a passwd entry `HOME=/`, which `op` cannot write its config under.
fn usable_home_or_temp(home: Option<OsString>) -> OsString {
    // Unset, empty, or a spelling of `/` (`/`, `//`, `/.`): what a uid with no
    // passwd entry gets, and never a writable home.
    home.filter(|h| {
        !std::path::Path::new(h).components().all(|c| {
            matches!(
                c,
                std::path::Component::RootDir | std::path::Component::CurDir
            )
        })
    })
    .unwrap_or_else(|| std::env::temp_dir().into_os_string())
}

/// Map `op`'s stderr onto a typed error.
///
/// `op` exits `1` for every failure, so the exit status carries no
/// information and the text is all there is. Only the authentication case is
/// matched here, because it is the only one reproducible without a live
/// account; everything else becomes [`HlError::SecretBackendFailed`]. Splitting
/// out "vault not granted" and "no such item" needs a real service account to
/// capture their wording — see the decision record's open items.
///
/// The returned message never includes `err` itself: `op` echoes the
/// reference back in its error text.
fn classify_failure(err: &[u8]) -> HlError {
    let text = String::from_utf8_lossy(err);

    if text.contains("error initializing client") || text.contains("No accounts configured") {
        return HlError::SecretBackendUnavailable {
            message: "the 1Password service-account token is missing, malformed or rejected"
                .to_string(),
        };
    }

    if text.contains("invalid secret reference") {
        return HlError::InvalidInput {
            message: "the 1Password CLI rejected the secret reference".to_string(),
        };
    }

    HlError::SecretBackendFailed {
        message: "the 1Password CLI could not read the reference".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op_ref(s: &str) -> OpRef {
        OpRef::parse(s).expect("valid reference")
    }

    /// A stub standing in for `op`: `/bin/echo` ignores the flags and prints
    /// its arguments, which is enough to prove argv reaches the child intact.
    fn stub(program: &str) -> OpResolver {
        OpResolver::new("token".to_string()).with_program(program)
    }

    #[tokio::test]
    async fn missing_binary_is_backend_unavailable() {
        let r = stub("/nonexistent/definitely-not-op");
        let err = r
            .fetch(&op_ref("op://v/i/f"))
            .await
            .expect_err("should fail");
        assert!(
            matches!(err, HlError::SecretBackendUnavailable { .. }),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn a_nonzero_exit_never_echoes_stderr() {
        // `false` exits 1 with no output, standing in for any op failure.
        let r = stub("/bin/false");
        let err = r
            .fetch(&op_ref("op://v/i/f"))
            .await
            .expect_err("should fail");
        let rendered = format!("{err}");
        assert!(
            !rendered.contains("op://"),
            "error text leaked the reference: {rendered}"
        );
    }

    /// Writes an executable stub that ignores its arguments and runs `body`.
    ///
    /// `/bin/sleep` cannot stand in directly: it would receive `read` as its
    /// duration and exit immediately instead of blocking.
    ///
    /// The file is written by a short-lived `/bin/sh`, never by this process.
    /// Tests run on many threads and every spawn forks the process: a child
    /// forked while a write fd is open keeps a copy of it until its own exec
    /// (CLOEXEC does not help before then), and exec of a file with a writer
    /// anywhere fails with `ETXTBSY` ("Text file busy"). The shell's fd table
    /// is never copied by a test thread, and the file is complete and closed
    /// once this returns.
    #[allow(
        clippy::disallowed_methods,
        reason = "a test fixture writer, not an operation's child"
    )]
    fn script_stub(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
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

    #[tokio::test]
    async fn a_timeout_is_reported_as_such() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stub_path = script_stub(dir.path(), "sleep 30");
        let r = OpResolver::new("token".to_string())
            .with_program(&stub_path)
            .with_timeout(Duration::from_millis(50));
        let err = r
            .fetch(&op_ref("op://v/i/f"))
            .await
            .expect_err("should time out");
        assert!(
            matches!(err, HlError::SecretBackendTimeout { .. }),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn a_secret_keeps_its_trailing_newline() {
        // The PEM case: the value legitimately ends in a newline, and
        // `--no-newline` means the child emits exactly the value. Anything
        // that strips here corrupts every key and certificate.
        let dir = tempfile::tempdir().expect("tempdir");
        let stub_path = script_stub(dir.path(), r#"printf 'line1\nline2\n'"#);
        let r = OpResolver::new("token".to_string()).with_program(&stub_path);
        let value = r.fetch(&op_ref("op://v/i/f")).await.expect("stub succeeds");
        assert_eq!(value.expose(), "line1\nline2\n");
    }

    #[tokio::test]
    async fn a_secret_keeps_trailing_whitespace() {
        // `.trim()` would eat this; the value is whatever the field holds.
        let dir = tempfile::tempdir().expect("tempdir");
        let stub_path = script_stub(dir.path(), r#"printf 'secret  '"#);
        let r = OpResolver::new("token".to_string()).with_program(&stub_path);
        let value = r.fetch(&op_ref("op://v/i/f")).await.expect("stub succeeds");
        assert_eq!(value.expose(), "secret  ");
    }

    #[tokio::test]
    async fn the_token_reaches_the_child_and_connect_vars_are_cleared() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stub_path = script_stub(
            dir.path(),
            r#"printf '%s|%s|%s' "$OP_SERVICE_ACCOUNT_TOKEN" "${OP_CONNECT_HOST:-unset}" "${OP_CONNECT_TOKEN:-unset}""#,
        );
        // Set the Connect vars in *this* process; the child must not see them.
        unsafe {
            std::env::set_var("OP_CONNECT_HOST", "https://connect.invalid");
            std::env::set_var("OP_CONNECT_TOKEN", "should-not-be-used");
        }
        let r = OpResolver::new("tok123".to_string()).with_program(&stub_path);
        let value = r.fetch(&op_ref("op://v/i/f")).await.expect("stub succeeds");
        unsafe {
            std::env::remove_var("OP_CONNECT_HOST");
            std::env::remove_var("OP_CONNECT_TOKEN");
        }
        assert_eq!(value.expose(), "tok123|unset|unset");
    }

    #[tokio::test]
    async fn the_child_sees_only_path_home_and_the_token() {
        let dir = tempfile::tempdir().expect("tempdir");
        // `env` is found through the PATH the child was given.
        let stub_path = script_stub(dir.path(), "env");
        // A server secret in *this* process; the child must not inherit it.
        unsafe {
            std::env::set_var("HL_TEST_OP_CLI_PLANTED", "leak-me");
            // A network setting, not a secret: forwarded.
            std::env::set_var("SSL_CERT_DIR", "/etc/test-ca");
        }
        let r = OpResolver::new("tok123".to_string())
            .with_program(&stub_path)
            .with_home("/the/child/home");
        let value = r.fetch(&op_ref("op://v/i/f")).await.expect("stub succeeds");
        unsafe {
            std::env::remove_var("HL_TEST_OP_CLI_PLANTED");
            std::env::remove_var("SSL_CERT_DIR");
        }

        let names: Vec<&str> = value
            .expose()
            .lines()
            .filter_map(|l| l.split_once('=').map(|(k, _)| k))
            .collect();
        assert!(
            !value.expose().contains("leak-me"),
            "the child inherited the server's environment: {names:?}"
        );
        for expected in ["PATH", "HOME", "OP_SERVICE_ACCOUNT_TOKEN"] {
            assert!(names.contains(&expected), "{expected} missing: {names:?}");
        }
        assert!(value.expose().contains("HOME=/the/child/home\n"));
        assert!(
            value.expose().contains("SSL_CERT_DIR=/etc/test-ca\n"),
            "a network setting was not forwarded: {names:?}"
        );
    }

    #[test]
    fn the_child_home_falls_back_to_the_server_home_then_the_temp_dir() {
        let r = OpResolver::new("t".to_string());
        assert!(!r.child_home().is_empty());
        let r = r.with_home("/h");
        assert_eq!(r.child_home(), OsString::from("/h"));
    }

    #[test]
    fn an_unusable_server_home_falls_back_to_the_temp_dir() {
        let temp = std::env::temp_dir().into_os_string();
        for home in [
            None,
            Some(OsString::new()),
            Some(OsString::from("/")),
            Some(OsString::from("//")),
            Some(OsString::from("/.")),
            Some(OsString::from("/./")),
        ] {
            assert_eq!(usable_home_or_temp(home.clone()), temp, "{home:?}");
        }
        assert_eq!(
            usable_home_or_temp(Some(OsString::from("/home/x"))),
            OsString::from("/home/x")
        );
    }

    #[tokio::test]
    async fn a_reference_with_shell_metacharacters_is_not_interpreted() {
        // `OpRef::parse` would reject most of these, but the guarantee under
        // test is the exec one: argv reaches the child as data, whatever it
        // contains, because there is no shell.
        let dir = tempfile::tempdir().expect("tempdir");
        let stub_path = script_stub(dir.path(), r#"printf '%s' "$4""#);
        let r = OpResolver::new("token".to_string()).with_program(&stub_path);
        let weird = OpRef {
            vault: "v; touch /tmp/pwned".to_string(),
            item: "i$(whoami)".to_string(),
            field: "f`id`".to_string(),
        };
        let value = r.fetch(&weird).await.expect("stub succeeds");
        assert_eq!(value.expose(), "op://v; touch /tmp/pwned/i$(whoami)/f`id`");
        assert!(
            !std::path::Path::new("/tmp/pwned").exists(),
            "the reference was interpreted by a shell"
        );
    }

    #[tokio::test]
    async fn stdout_is_taken_verbatim_with_no_trimming() {
        // `cat` echoes stdin — but stdin is null, so use a stub that emits a
        // known trailing newline via `printf`. `/bin/echo` appends one, which
        // is exactly the byte a strip would wrongly remove.
        let r = stub("/bin/echo");
        let value = r.fetch(&op_ref("op://v/i/f")).await.expect("stub succeeds");
        // `echo read --no-newline -- op://v/i/f` prints its args plus "\n".
        // The trailing newline must survive: this is the PEM case.
        assert!(
            value.expose().ends_with('\n'),
            "a trailing newline was stripped; PEM keys would be corrupted"
        );
        assert!(value.expose().contains("op://v/i/f"));
    }

    #[test]
    fn classify_matches_the_verified_auth_failure() {
        let real = b"[ERROR] 2026/09/21 could not read secret 'op://v/i/f': \
                     error initializing client: Validation: (failed to session.DecodeSACredentials)";
        assert!(matches!(
            classify_failure(real),
            HlError::SecretBackendUnavailable { .. }
        ));
    }

    #[test]
    fn classify_never_includes_the_reference() {
        let real = b"[ERROR] could not read secret 'op://vault/item/field': something new";
        let err = classify_failure(real);
        let rendered = format!("{err}");
        assert!(!rendered.contains("op://"), "leaked: {rendered}");
        assert!(!rendered.contains("vault"), "leaked: {rendered}");
    }

    #[test]
    fn debug_never_renders_the_token() {
        let r = OpResolver::new("ops_supersecret".to_string());
        let rendered = format!("{r:?}");
        assert!(!rendered.contains("ops_supersecret"), "leaked: {rendered}");
    }

    // ---- construction from the environment, via an injected lookup ---------

    fn env_of<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            vars.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_string())
        }
    }

    fn no_file(_: &str) -> std::io::Result<String> {
        panic!("read a file");
    }

    #[test]
    fn no_token_is_no_backend() {
        assert!(
            OpResolver::from_lookup(env_of(&[(TIMEOUT_VAR, "5")]), no_file)
                .unwrap()
                .is_none()
        );
        assert!(OpResolver::from_settings(None, Some("5")).is_none());
    }

    #[test]
    fn a_token_and_its_timeout_build_the_resolver() {
        let r = OpResolver::from_lookup(
            env_of(&[(TOKEN_VAR, "ops_tok"), (TIMEOUT_VAR, "42")]),
            no_file,
        )
        .unwrap()
        .expect("a resolver");
        assert_eq!(r.timeout, Duration::from_secs(42));
        assert_eq!(r.token.as_str(), "ops_tok");
    }

    #[test]
    fn a_missing_or_unparsable_timeout_is_the_default() {
        for raw in [
            None,
            Some(""),
            Some("soon"),
            Some("-1"),
            Some("1.5"),
            Some("0"),
        ] {
            let r = OpResolver::from_settings(Some("t".into()), raw).unwrap();
            assert_eq!(r.timeout, DEFAULT_TIMEOUT, "{raw:?}");
        }
    }

    #[test]
    fn the_token_may_come_from_a_file() {
        let name = format!("{TOKEN_VAR}_FILE");
        let r = OpResolver::from_lookup(env_of(&[(name.as_str(), "/run/secrets/op")]), |p| {
            assert_eq!(p, "/run/secrets/op");
            Ok("from_file\n".to_string())
        })
        .unwrap()
        .expect("a resolver");
        assert_eq!(r.token.as_str(), "from_file");
    }

    #[test]
    fn a_token_given_both_ways_is_an_error() {
        let name = format!("{TOKEN_VAR}_FILE");
        let e = OpResolver::from_lookup(
            env_of(&[(TOKEN_VAR, "a"), (name.as_str(), "/run/secrets/op")]),
            no_file,
        )
        .unwrap_err();
        assert!(e.to_string().contains("both set"), "{e}");
    }
}
