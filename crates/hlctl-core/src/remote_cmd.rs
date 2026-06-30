//! Shell-safe remote command builder for homelab-ctl.
//!
//! [`RemoteCmd`] constructs a shell command string destined for a remote
//! `sh -c` invocation over SSH.  Every argument pushed through the normal
//! entry points ([`RemoteCmd::new`], [`arg`][RemoteCmd::arg],
//! [`args`][RemoteCmd::args], [`in_dir`][RemoteCmd::in_dir]) is
//! shell-quoted via the existing [`shell_quote`] helper in `ssh.rs`, so it
//! is impossible to accidentally pass an unquoted runtime string.
//!
//! The ONLY way to inject literal, unquoted shell text is
//! [`push_literal`][RemoteCmd::push_literal], which is restricted to
//! `&'static str`.  That restriction is enforced at compile time: a
//! runtime-owned `String` cannot be passed, so the classic "forgot to quote
//! the last field" class of bugs is unrepresentable.
//!
//! [`validate_identifier`] provides a strict allowlist check for
//! node/project/service/owner/group names, intended for use at config-parse
//! time.

use crate::error::SshError;
use crate::ssh::shell_quote;

// ---------------------------------------------------------------------------
// RemoteCmd
// ---------------------------------------------------------------------------

/// Builder for a shell command string destined for a remote `sh -c` over SSH.
///
/// # Safety model
///
/// - [`new`][Self::new], [`arg`][Self::arg], [`args`][Self::args], and
///   [`in_dir`][Self::in_dir] all shell-quote their input via [`shell_quote`].
/// - [`push_literal`][Self::push_literal] takes `&'static str` **only** —
///   the `'static` bound is a compile-time guarantee that a runtime-owned
///   `String` cannot be injected as bare shell syntax.  Use this exclusively
///   for known-safe shell operators such as `"&&"`, `"2>/dev/null"`,
///   `"compose pull"`, etc.
///
/// # Example
///
/// ```rust
/// use hlctl_core::remote_cmd::RemoteCmd;
///
/// let cmd = RemoteCmd::new("docker")?
///     .arg("compose")?
///     .arg("pull")?
///     .push_literal("&&")
///     .push_literal("echo")
///     .push_literal("done")
///     .build();
/// // cmd == "docker compose pull && echo done"
/// # Ok::<(), hlctl_core::SshError>(())
/// ```
#[derive(Debug, Clone)]
pub struct RemoteCmd {
    parts: Vec<String>,
}

impl RemoteCmd {
    /// Create a new [`RemoteCmd`] with `program` as the first token.
    ///
    /// `program` is shell-quoted; returns `Err` if quoting fails (e.g. null
    /// byte in input).
    pub fn new(program: &str) -> Result<Self, SshError> {
        Ok(Self {
            parts: vec![shell_quote(program)?],
        })
    }

    /// Append a single shell-quoted argument.
    pub fn arg(mut self, arg: &str) -> Result<Self, SshError> {
        self.parts.push(shell_quote(arg)?);
        Ok(self)
    }

    /// Append multiple shell-quoted arguments.
    pub fn args<'a>(mut self, args: impl IntoIterator<Item = &'a str>) -> Result<Self, SshError> {
        for a in args {
            self.parts.push(shell_quote(a)?);
        }
        Ok(self)
    }

    /// Append a literal, unquoted shell fragment.
    ///
    /// The `&'static str` bound is intentional and load-bearing: it is a
    /// compile-time guarantee that only string literals (or other
    /// `'static`-lifetime string slices) can be passed here.  A runtime
    /// `String` **cannot** be coerced to `&'static str`, so this method
    /// cannot be misused to inject dynamic, unsanitised input.
    ///
    /// Use exclusively for shell operators and known-safe sub-commands:
    /// `"&&"`, `"||"`, `";"`, `"2>/dev/null"`, `"compose pull"`, etc.
    pub fn push_literal(mut self, fragment: &'static str) -> Self {
        self.parts.push(fragment.to_string());
        self
    }

    /// Prepend `cd <quoted_dir> &&` before the command parts built so far.
    ///
    /// `dir` is shell-quoted; returns `Err` if quoting fails.
    pub fn in_dir(mut self, dir: &str) -> Result<Self, SshError> {
        let cd = format!("cd {} &&", shell_quote(dir)?);
        self.parts.insert(0, cd);
        Ok(self)
    }

    /// Consume the builder and return the final shell command string.
    pub fn build(self) -> String {
        self.parts.join(" ")
    }
}

// ---------------------------------------------------------------------------
// validate_identifier
// ---------------------------------------------------------------------------

/// Strict identifier check for node/project/service/owner/group names.
///
/// Accepts non-empty strings of `[A-Za-z0-9._-]+` with at most 64 characters.
/// Returns `Err(SshError::Quote)` for anything that fails the check, with a
/// message that names the `kind` (e.g. `"service"`, `"node"`) and the rejected
/// value.
///
/// Intended for use at config-parse time so that invalid identifiers are caught
/// before they can reach shell-expansion contexts.
pub fn validate_identifier(kind: &str, value: &str) -> Result<(), SshError> {
    if value.is_empty() {
        return Err(SshError::Quote(format!(
            "invalid {kind} identifier: must be non-empty"
        )));
    }
    if value.len() > 64 {
        return Err(SshError::Quote(format!(
            "invalid {kind} identifier {value:?}: exceeds 64 characters (len={})",
            value.len()
        )));
    }
    // CE-4: flag injection guard — mirrors validate_git_ref.
    // A value that starts with '-' would be parsed as a flag/option by the
    // downstream CLI (docker, docker compose) rather than as a positional
    // argument, even though the string passes the charset check.
    if value.starts_with('-') {
        return Err(SshError::Quote(format!(
            "invalid {kind} identifier {value:?}: must not start with '-' (CE-4 flag injection guard)"
        )));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return Err(SshError::Quote(format!(
            "invalid {kind} identifier {value:?}: only [A-Za-z0-9._-] are allowed"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::process::Command as StdCommand;

    use super::*;

    // -----------------------------------------------------------------------
    // build() — shell metacharacter quoting
    // -----------------------------------------------------------------------

    /// Each adversarial input must appear in build() as a single quoted token,
    /// not as bare shell syntax that would affect the surrounding command.
    /// shlex wraps metacharacter-containing strings in single quotes, so the
    /// entire token is quoted and the metacharacters are inert.
    #[test]
    fn build_quotes_semicolon_injection() {
        // "web; rm -rf /" → shlex produces 'web; rm -rf /' (whole token single-quoted)
        let cmd = RemoteCmd::new("docker")
            .unwrap()
            .arg("web; rm -rf /")
            .unwrap()
            .build();
        assert!(
            cmd.contains("'web; rm -rf /'"),
            "semicolon injection must be single-quoted; got: {cmd:?}"
        );
    }

    #[test]
    fn build_quotes_dollar_subshell() {
        // "$(touch x)" → shlex produces '$(touch x)' (inside single quotes, no expansion)
        let cmd = RemoteCmd::new("echo")
            .unwrap()
            .arg("$(touch x)")
            .unwrap()
            .build();
        assert!(
            cmd.contains("'$(touch x)'"),
            "dollar-paren must be single-quoted; got: {cmd:?}"
        );
    }

    #[test]
    fn build_quotes_backticks() {
        // "`id`" → shlex produces '`id`' (inside single quotes, no expansion)
        let cmd = RemoteCmd::new("echo").unwrap().arg("`id`").unwrap().build();
        assert!(
            cmd.contains("'`id`'"),
            "backtick must be single-quoted; got: {cmd:?}"
        );
    }

    #[test]
    fn build_quotes_spaces() {
        let cmd = RemoteCmd::new("echo")
            .unwrap()
            .arg("a b c")
            .unwrap()
            .build();
        // "a b c" must be a single quoted token, not three separate words.
        // shlex produces 'a b c'
        assert!(
            cmd.contains("'a b c'"),
            "spaced arg must be single-quoted; got: {cmd:?}"
        );
    }

    #[test]
    fn build_quotes_single_quotes() {
        let input = "it's";
        let cmd = RemoteCmd::new("echo").unwrap().arg(input).unwrap().build();
        // Must not appear as a bare unquoted single quote
        // shlex would produce something like 'it'"'"'s'
        let built = cmd;
        // Verify the token is not literally: echo it's  (unquoted apostrophe)
        assert_ne!(
            built,
            format!("echo {input}"),
            "single quote must be quoted; got: {built:?}"
        );
    }

    #[test]
    fn build_quotes_double_quotes() {
        let input = r#"say "hello""#;
        let cmd = RemoteCmd::new("echo").unwrap().arg(input).unwrap().build();
        // The raw double-quote chars must not appear unguarded as shell word
        // delimiters — shlex wraps them in single quotes.
        assert!(
            cmd.contains("'say"),
            "double-quote-containing arg must be single-quoted; got: {cmd:?}"
        );
    }

    #[test]
    fn build_quotes_newline() {
        let input = "line1\nline2";
        let cmd = RemoteCmd::new("echo").unwrap().arg(input).unwrap().build();
        // A bare newline in the command string would start a new shell command.
        // After quoting, the newline must only appear inside quotes.
        // The overall token must not contain a bare (unquoted) newline.
        let token = cmd.strip_prefix("echo ").unwrap_or(&cmd);
        // token should be single-quoted and the newline should be inside.
        assert!(
            token.starts_with('\''),
            "newline-containing arg must be single-quoted; got token: {token:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Roundtrip test — sh evaluation
    // -----------------------------------------------------------------------

    /// For each adversarial input, build a RemoteCmd with it as the sole arg
    /// to `printf '%s'`, then run the resulting command through `sh -c` and
    /// assert the output equals the original input exactly.
    #[test]
    fn roundtrip_sh_eval_adversarial_inputs() {
        let cases: &[&str] = &[
            "web; rm -rf /",
            "$(touch x)",
            "`id`",
            "a b c",
            "it's",
            r#"say "hello""#,
            "line1\nline2",
            "$HOME",
            "&&",
            "||",
            ">outfile",
            "2>/dev/null",
            "path with spaces/file.txt",
            "tab\there",
        ];

        for &input in cases {
            let cmd = RemoteCmd::new("printf")
                .unwrap()
                .arg("%s")
                .unwrap()
                .arg(input)
                .unwrap()
                .build();

            let got = sh_eval_raw(&cmd);
            assert_eq!(
                got, input,
                "roundtrip failed for {input:?}: sh produced {got:?} from command {cmd:?}"
            );
        }
    }

    /// Run `sh -c <script>` and return stdout verbatim (no trim).
    fn sh_eval_raw(script: &str) -> String {
        let output = StdCommand::new("sh")
            .arg("-c")
            .arg(script)
            .output()
            .expect("sh not available");
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    // -----------------------------------------------------------------------
    // in_dir
    // -----------------------------------------------------------------------

    #[test]
    fn in_dir_prepends_cd() {
        let cmd = RemoteCmd::new("ls")
            .unwrap()
            .in_dir("/srv/app with spaces")
            .unwrap()
            .build();
        assert!(
            cmd.starts_with("cd "),
            "in_dir must prepend cd; got: {cmd:?}"
        );
        assert!(cmd.contains("&&"), "in_dir must include &&; got: {cmd:?}");
        assert!(cmd.ends_with("ls"), "program must follow &&; got: {cmd:?}");
    }

    #[test]
    fn in_dir_quotes_the_directory() {
        let cmd = RemoteCmd::new("ls")
            .unwrap()
            .in_dir("/path/with spaces")
            .unwrap()
            .build();
        assert!(
            cmd.contains("'/path/with spaces'"),
            "directory must be quoted; got: {cmd:?}"
        );
    }

    // -----------------------------------------------------------------------
    // push_literal — compile-time &'static str enforcement
    // -----------------------------------------------------------------------

    /// push_literal with a string literal must compile and appear verbatim.
    ///
    /// The compile-time enforcement that a runtime `String` is rejected is
    /// documented by the API (the `&'static str` parameter type) and is
    /// verified by the type system — no runtime test is needed or possible.
    #[test]
    fn push_literal_static_str_appears_verbatim() {
        let cmd = RemoteCmd::new("docker")
            .unwrap()
            .push_literal("compose")
            .push_literal("pull")
            .build();
        assert_eq!(cmd, "docker compose pull");
    }

    #[test]
    fn push_literal_operator_and_quoted_arg() {
        let cmd = RemoteCmd::new("true")
            .unwrap()
            .push_literal("&&")
            .arg("echo hello")
            .unwrap()
            .build();
        assert_eq!(cmd, "true && 'echo hello'");
    }

    // -----------------------------------------------------------------------
    // validate_identifier
    // -----------------------------------------------------------------------

    #[test]
    fn validate_identifier_accepts_valid_names() {
        assert!(validate_identifier("service", "web").is_ok());
        assert!(validate_identifier("service", "my-app_1").is_ok());
        assert!(validate_identifier("service", "a.b").is_ok());
        assert!(validate_identifier("node", "charlie").is_ok());
        assert!(validate_identifier("node", "node-01").is_ok());
        assert!(validate_identifier("project", "homelab.ctl").is_ok());
        // Exactly 64 characters — must be accepted.
        let max_len: String = "a".repeat(64);
        assert!(
            validate_identifier("service", &max_len).is_ok(),
            "64-char identifier must be accepted"
        );
    }

    #[test]
    fn validate_identifier_rejects_empty() {
        let result = validate_identifier("service", "");
        assert!(result.is_err(), "empty identifier must be rejected");
        match result.unwrap_err() {
            SshError::Quote(msg) => assert!(
                msg.contains("non-empty"),
                "error message should mention non-empty; got: {msg:?}"
            ),
            other => panic!("expected SshError::Quote; got: {other:?}"),
        }
    }

    #[test]
    fn validate_identifier_rejects_colon() {
        // "root:backdoor" — colon is not in [A-Za-z0-9._-]
        let result = validate_identifier("owner", "root:backdoor");
        assert!(result.is_err(), "colon must be rejected; got: ok");
    }

    #[test]
    fn validate_identifier_rejects_space() {
        let result = validate_identifier("service", "a b");
        assert!(result.is_err(), "space must be rejected; got: ok");
    }

    #[test]
    fn validate_identifier_rejects_semicolon() {
        let result = validate_identifier("service", "x;y");
        assert!(result.is_err(), "semicolon must be rejected; got: ok");
    }

    #[test]
    fn validate_identifier_rejects_65_chars() {
        let too_long: String = "a".repeat(65);
        let result = validate_identifier("service", &too_long);
        assert!(
            result.is_err(),
            "65-char identifier must be rejected; got: ok"
        );
        match result.unwrap_err() {
            SshError::Quote(msg) => assert!(
                msg.contains("64"),
                "error message should mention 64-char limit; got: {msg:?}"
            ),
            other => panic!("expected SshError::Quote; got: {other:?}"),
        }
    }

    #[test]
    fn validate_identifier_error_names_kind() {
        let result = validate_identifier("node", "bad name");
        match result.unwrap_err() {
            SshError::Quote(msg) => assert!(
                msg.contains("node"),
                "error message should name the kind; got: {msg:?}"
            ),
            other => panic!("expected SshError::Quote; got: {other:?}"),
        }
    }

    // CE-4 flag injection guard tests
    #[test]
    fn validate_identifier_rejects_double_dash_flag() {
        // CE-4: "--no-deps" starts with '-' — must be rejected to prevent flag injection
        // when the value is passed as a positional argument to docker/docker compose.
        let result = validate_identifier("service", "--no-deps");
        assert!(result.is_err(), "--no-deps must be rejected");
        match result.unwrap_err() {
            SshError::Quote(msg) => {
                assert!(
                    msg.contains("flag injection") || msg.contains("'-'"),
                    "error message should mention the leading-dash guard; got: {msg:?}"
                );
            }
            other => panic!("expected SshError::Quote; got: {other:?}"),
        }
    }

    #[test]
    fn validate_identifier_rejects_single_dash_flag() {
        // CE-4: short flags like "-f" must also be rejected.
        let result = validate_identifier("service", "-f");
        assert!(
            result.is_err(),
            "-f must be rejected (flag injection guard)"
        );
    }

    #[test]
    fn validate_identifier_accepts_names_with_internal_dash() {
        // A dash that is NOT in the leading position must still be accepted
        // (e.g. "my-app_1", "node-01").
        assert!(validate_identifier("service", "my-app_1").is_ok());
        assert!(validate_identifier("node", "node-01").is_ok());
        assert!(validate_identifier("service", "a-b-c").is_ok());
    }

    // -----------------------------------------------------------------------
    // args() convenience method
    // -----------------------------------------------------------------------

    #[test]
    fn args_quotes_all_items() {
        let cmd = RemoteCmd::new("cmd")
            .unwrap()
            .args(["normal", "with space", "semi;colon"])
            .unwrap()
            .build();
        assert!(
            cmd.contains("normal"),
            "plain arg must appear; got: {cmd:?}"
        );
        assert!(
            cmd.contains("'with space'"),
            "spaced arg must be quoted; got: {cmd:?}"
        );
        assert!(
            cmd.contains("'semi;colon'"),
            "semicolon arg must be single-quoted; got: {cmd:?}"
        );
    }
}
