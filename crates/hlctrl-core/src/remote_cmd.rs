//! Shell-safe remote command builder for homelab-ctrl.
//!
//! [`RemoteCmd`] constructs a shell command string destined for a remote
//! `sh -c` invocation over SSH.  Every argument pushed through the normal
//! entry points ([`RemoteCmd::new`], [`arg`][RemoteCmd::arg],
//! [`args`][RemoteCmd::args]) is
//! shell-quoted via the existing [`shell_quote`] helper in `ssh.rs`, so it
//! is impossible to accidentally pass an unquoted runtime string.
//!
//! The ONLY way to inject literal, unquoted shell text is a [`Frag`] — passed
//! to [`literal`][RemoteCmd::literal] or
//! [`push_literal`][RemoteCmd::push_literal] — and a `Frag`
//! wraps only a `&'static str`.  A runtime-owned `String` cannot be passed, so
//! the classic "forgot to quote the last field" class of bugs is
//! unrepresentable.  A `Frag` is made with [`frag!`](crate::frag), which checks
//! the text at compile time.
//!
//! The builder is not optional: every [`SshRunner`] method takes a
//! `&RemoteCmd`, never a `&str`, so a `format!`-built command string cannot
//! reach a remote shell at all — the mismatch is a compile error.
//!
//! Node operations do not go through this builder: each is a typed call to
//! the node-side helper (`hlctrl-priv`, via
//! [`PrivClient`](crate::priv_client::PrivClient)). This builder is the only
//! way to hand text to the SSH transport directly.
//!
//! # Elevation
//!
//! No command built here may run `sudo`: privileged work is done by the
//! helper, which runs as root itself. The builder refuses it in two layers:
//!
//! - **Compile time, for static text.** [`frag!`](crate::frag) fails the build
//!   when its fragment names the elevation program as a shell word (bare or as
//!   a path's last component). Every unquoted fragment a command can contain
//!   is a `Frag`, so no `&'static str` in this workspace can splice in an
//!   elevated invocation.
//! - **Construction time, for runtime values.** [`new`][RemoteCmd::new] and the
//!   value methods return [`SshError::Quote`] for a value whose basename is the
//!   elevation program when it would land in command position (the first
//!   word, or the word after a shell operator such as `&&`, `;`, `|`, `(` or a
//!   command-running keyword such as `env` or `exec`). The same value as an
//!   ordinary argument — a file or directory that happens to have that name —
//!   is accepted. Nothing panics.
//!
//! **What this cannot guarantee.** A remote command is shell text run by
//! `sh -c`, so Rust's type system cannot see every way a runtime string
//! reaches command position: a value handed to another program that runs it
//! (an rsync `--rsync-path=`, an `sh -c` argument) is ordinary data to this
//! builder.
//!
//! [`validate_identifier`] provides a strict allowlist check for
//! node/project/service/owner/group names, intended for use at config-parse
//! time.
//!
//! [`SshRunner`]: crate::ssh::SshRunner

use crate::error::SshError;
use crate::ssh::shell_quote;

// ---------------------------------------------------------------------------
// The `sudo` guard
// ---------------------------------------------------------------------------

/// The one program no remote command may run: privileged work goes through the
/// node-side helper (`hlctrl-priv`), never through an elevated shell command.
const SUDO: &str = "sudo";

/// A byte that continues a shell word, for the elevation-token scan.
const fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/')
}

/// Is `bytes[start..end]` the elevation program, after its last `/`?
const fn basename_is_elevation(bytes: &[u8], start: usize, end: usize) -> bool {
    let mut base = start;
    let mut i = start;
    while i < end {
        if bytes[i] == b'/' {
            base = i + 1;
        }
        i += 1;
    }
    let want = SUDO.as_bytes();
    if end - base != want.len() {
        return false;
    }
    let mut j = 0;
    while j < want.len() {
        if bytes[base + j] != want[j] {
            return false;
        }
        j += 1;
    }
    true
}

/// Does `fragment` contain `sudo` as a shell word (or as the basename of a
/// path word, `/usr/bin/sudo`)?
///
/// A `const fn` so [`frag!`](crate::frag) can evaluate it at compile time:
/// this is the check that makes a static [`RemoteCmd`] fragment naming the
/// elevation program a build failure.
const fn contains_elevation_token(fragment: &str) -> bool {
    let bytes = fragment.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if is_word_byte(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_word_byte(bytes[i]) {
                i += 1;
            }
            if basename_is_elevation(bytes, start, i) {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

/// Is `value`, taken as one shell word, the elevation program — `sudo` or a
/// path whose last component is `sudo`? A value merely containing the word
/// (`"my sudo notes"`, `/etc/sudoers.d`) is not.
const fn is_elevation_program(value: &str) -> bool {
    let bytes = value.as_bytes();
    basename_is_elevation(bytes, 0, bytes.len())
}

/// Shell words after which the next word is run as a command.
const COMMAND_PREFIX_WORDS: &[&str] = &[
    "&&", "||", ";", "|", "(", "$(", "{", "!", "then", "do", "else", "elif", "if", "while",
    "until", "exec", "command", "env", "nice", "nohup", "xargs", "time",
];

/// Would a word that follows the shell text `preceding` be run as a command?
///
/// True for the first word (nothing but blanks before it) and for a word
/// after a shell operator or a command-running keyword
/// ([`COMMAND_PREFIX_WORDS`]), including an operator glued to the end of the
/// previous token (`sleep 60;`). A word after anything else — `chown :`,
/// `--name=`, an ordinary argument — is an argument.
fn at_command_position(preceding: &str) -> bool {
    let last = preceding.trim_end_matches([' ', '\t', '\n']);
    if last.is_empty() || last.ends_with([';', '|', '&', '(', '`', '{']) {
        return true;
    }
    last.rsplit([' ', '\t', '\n'])
        .next()
        .is_some_and(|w| COMMAND_PREFIX_WORDS.contains(&w))
}

// ---------------------------------------------------------------------------
// Frag
// ---------------------------------------------------------------------------

/// A literal, unquoted shell fragment: a `&'static str` that does not name
/// the elevation program.
///
/// Build one with [`frag!`](crate::frag), which evaluates the check in a
/// `const` block, so a fragment that fails it is a **compile error**, never a
/// runtime panic:
///
/// ```compile_fail
/// use hlctrl_core::frag;
/// let _ = frag!("&& /usr/bin/sudo chown");
/// ```
///
/// [`Frag::new`] is the same check as a `const fn` returning `Option`, for a
/// fragment chosen at run time from a fixed set of `'static` strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frag(&'static str);

impl Frag {
    /// `Some` unless `fragment` names the elevation program as a shell word.
    /// Prefer [`frag!`](crate::frag), which turns `None` into a compile error.
    pub const fn new(fragment: &'static str) -> Option<Self> {
        if contains_elevation_token(fragment) {
            None
        } else {
            Some(Self(fragment))
        }
    }

    /// The fragment's text.
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// A compile-time-checked [`Frag`] from a `const` `&'static str` expression.
///
/// ```rust
/// use hlctrl_core::frag;
/// use hlctrl_core::remote_cmd::RemoteCmd;
///
/// let cmd = RemoteCmd::new("true")?.push_literal(frag!("&& echo ok")).build();
/// assert_eq!(cmd, "true && echo ok");
/// # Ok::<(), hlctrl_core::SshError>(())
/// ```
///
/// A fragment naming the elevation program fails the build: privileged work
/// goes through the node-side helper, never a `sudo` command.
#[macro_export]
macro_rules! frag {
    ($fragment:expr) => {
        const {
            match $crate::remote_cmd::Frag::new($fragment) {
                ::core::option::Option::Some(f) => f,
                ::core::option::Option::None => ::core::panic!(
                    "this RemoteCmd fragment would run sudo: privileged work goes through \
                     the hlctrl-priv helper"
                ),
            }
        }
    };
}

/// The shell text a word appended after `parts` follows: the last part that
/// is not blank (blank parts render to nothing but spaces), or `""` at the
/// start of the command.
fn preceding(parts: &[String]) -> &str {
    parts
        .iter()
        .rev()
        .find(|p| !p.trim_matches([' ', '\t', '\n']).is_empty())
        .map_or("", String::as_str)
}

fn elevation_rejected(what: &str, value: &str) -> SshError {
    SshError::Quote(format!(
        "{what} {value:?} rejected: it would run sudo, and privileged work goes through \
         the hlctrl-priv helper"
    ))
}

/// Reject a runtime value that would run the elevation program: its basename
/// is the program and it lands in command position
/// ([`at_command_position`]). The same value as an ordinary argument (a path
/// that happens to have that name) is accepted.
fn reject_elevation_value(parts: &[String], what: &str, value: &str) -> Result<(), SshError> {
    if is_elevation_program(value) && at_command_position(preceding(parts)) {
        return Err(elevation_rejected(what, value));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// RemoteCmd
// ---------------------------------------------------------------------------

/// Builder for a shell command string destined for a remote `sh -c` over SSH.
///
/// # Safety model
///
/// - [`new`][Self::new], [`arg`][Self::arg] and [`args`][Self::args] all
///   shell-quote their input via [`shell_quote`].
/// - [`push_literal`][Self::push_literal] takes a [`Frag`] **only** — a
///   `&'static str` checked at compile time by [`frag!`](crate::frag), so a
///   runtime-owned `String` cannot be injected as bare shell syntax.  Use it
///   exclusively for known-safe shell operators such as `"&&"`,
///   `"2>/dev/null"`, `"compose pull"`, etc.
///
/// # Example
///
/// ```rust
/// use hlctrl_core::frag;
/// use hlctrl_core::remote_cmd::RemoteCmd;
///
/// let cmd = RemoteCmd::new("docker")?
///     .arg("compose")?
///     .arg("pull")?
///     .push_literal(frag!("&&"))
///     .push_literal(frag!("echo"))
///     .push_literal(frag!("done"))
///     .build();
/// // cmd == "docker compose pull && echo done"
/// # Ok::<(), hlctrl_core::SshError>(())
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
    ///
    /// Returns [`SshError::Quote`] for a `program` whose basename is the
    /// elevation program (bare or as a path): privileged work goes through the
    /// node-side helper, never a `sudo` command.
    pub fn new(program: &str) -> Result<Self, SshError> {
        reject_elevation_value(&[], "program", program)?;
        Ok(Self {
            parts: vec![shell_quote(program)?],
        })
    }

    /// Start a command with a literal, unquoted shell fragment.
    ///
    /// The [`Frag`] is the same compile-time guarantee as
    /// [`push_literal`][Self::push_literal]: only checked static text can
    /// open the command.  Use it when the first token is shell syntax rather
    /// than a program name — e.g. a subshell `(` or a `for`/`while` opener.
    pub fn literal(fragment: Frag) -> Self {
        Self {
            parts: vec![fragment.as_str().to_string()],
        }
    }

    /// Append a single shell-quoted argument.
    ///
    /// Returns [`SshError::Quote`] if quoting fails, or if `arg` would run the
    /// elevation program (see the [module docs](self#elevation)).
    pub fn arg(mut self, arg: &str) -> Result<Self, SshError> {
        reject_elevation_value(&self.parts, "argument", arg)?;
        self.parts.push(shell_quote(arg)?);
        Ok(self)
    }

    /// Append multiple shell-quoted arguments, each checked as
    /// [`arg`][Self::arg] checks one.
    pub fn args<'a>(mut self, args: impl IntoIterator<Item = &'a str>) -> Result<Self, SshError> {
        for a in args {
            reject_elevation_value(&self.parts, "argument", a)?;
            self.parts.push(shell_quote(a)?);
        }
        Ok(self)
    }

    /// Append a literal, unquoted shell fragment.
    ///
    /// The [`Frag`] parameter is intentional and load-bearing: a `Frag` wraps
    /// only a `&'static str`, so a runtime `String` **cannot** be passed and
    /// this method cannot be misused to inject dynamic, unsanitised input; and
    /// [`frag!`](crate::frag) checks at compile time that the text does not
    /// name the elevation program.
    ///
    /// Use exclusively for shell operators and known-safe sub-commands:
    /// `"&&"`, `"||"`, `";"`, `"2>/dev/null"`, `"compose pull"`, etc.
    pub fn push_literal(mut self, fragment: Frag) -> Self {
        self.parts.push(fragment.as_str().to_string());
        self
    }

    /// Render the command without consuming the builder.
    ///
    /// This is what [`SshRunner::run_remote`] sends to the remote `sh -c`.
    ///
    /// [`SshRunner::run_remote`]: crate::ssh::SshRunner::run_remote
    pub fn to_command_string(&self) -> String {
        self.parts.join(" ")
    }

    /// Consume the builder and return the final shell command string.
    pub fn build(self) -> String {
        self.parts.join(" ")
    }
}

impl std::fmt::Display for RemoteCmd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_command_string())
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
            .push_literal(frag!("compose"))
            .push_literal(frag!("pull"))
            .build();
        assert_eq!(cmd, "docker compose pull");
    }

    #[test]
    fn push_literal_operator_and_quoted_arg() {
        let cmd = RemoteCmd::new("true")
            .unwrap()
            .push_literal(frag!("&&"))
            .arg("echo hello")
            .unwrap()
            .build();
        assert_eq!(cmd, "true && 'echo hello'");
    }

    // -----------------------------------------------------------------------
    // literal / to_command_string
    // -----------------------------------------------------------------------

    #[test]
    fn literal_opens_a_command_with_shell_syntax() {
        let cmd = RemoteCmd::literal(frag!("( echo"))
            .arg("hi")
            .unwrap()
            .build();
        assert_eq!(cmd, "( echo hi");
    }

    /// `to_command_string` must render exactly what `build` would, without
    /// consuming the builder — `SshRunner` calls it on a `&RemoteCmd`.
    #[test]
    fn to_command_string_matches_build() {
        let cmd = RemoteCmd::new("docker")
            .unwrap()
            .push_literal(frag!("logs --tail"))
            .arg("50")
            .unwrap()
            .arg("web 1")
            .unwrap();
        let rendered = cmd.to_command_string();
        assert_eq!(rendered, cmd.to_string());
        assert_eq!(rendered, cmd.build());
    }

    // -----------------------------------------------------------------------
    // Elevation guard on runtime values
    // -----------------------------------------------------------------------

    fn quote_err(r: Result<RemoteCmd, SshError>) -> String {
        match r {
            Err(SshError::Quote(msg)) => msg,
            other => panic!("expected SshError::Quote, got {other:?}"),
        }
    }

    #[test]
    fn new_rejects_the_elevation_program_bare_or_by_path() {
        for program in ["sudo", "/usr/bin/sudo", "/run/wrappers/bin/sudo"] {
            let msg = quote_err(RemoteCmd::new(program));
            assert!(msg.contains("would run sudo"), "{program}: {msg}");
        }
        // Only the basename counts.
        assert!(RemoteCmd::new("sudoedit-helper").is_ok());
        assert!(RemoteCmd::new("/srv/sudo/bin/tool").is_ok());
    }

    /// A value named like the elevation program is an ordinary argument
    /// unless it would be run as a command.
    #[test]
    fn arg_rejects_the_elevation_program_only_in_command_position() {
        // Ordinary operand positions: accepted.
        assert_eq!(
            RemoteCmd::new("ls")
                .unwrap()
                .arg("sudo")
                .unwrap()
                .arg("/usr/bin/sudo")
                .unwrap()
                .build(),
            "ls sudo /usr/bin/sudo"
        );

        // After an operator or a command-running word: rejected.
        let after = |lit: Frag| RemoteCmd::new("true").unwrap().push_literal(lit);
        for lit in [
            frag!("&&"),
            frag!("||"),
            frag!(";"),
            frag!("|"),
            frag!("x=$("),
            frag!("then"),
        ] {
            let msg = quote_err(after(lit).arg("sudo"));
            assert!(msg.contains("would run sudo"), "{lit:?}: {msg}");
        }
        quote_err(RemoteCmd::new("env").unwrap().arg("/usr/bin/sudo"));
        quote_err(RemoteCmd::literal(frag!("(")).args(["sudo", "zfs"]));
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
        assert!(validate_identifier("project", "homelab.ctrl").is_ok());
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
