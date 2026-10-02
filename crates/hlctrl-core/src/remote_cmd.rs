//! Shell-safe remote command builder for homelab-ctrl.
//!
//! [`RemoteCmd`] constructs a shell command string destined for a remote
//! `sh -c` invocation over SSH.  Every argument pushed through the normal
//! entry points ([`RemoteCmd::new`], [`arg`][RemoteCmd::arg],
//! [`args`][RemoteCmd::args], [`in_dir`][RemoteCmd::in_dir]) is
//! shell-quoted via the existing [`shell_quote`] helper in `ssh.rs`, so it
//! is impossible to accidentally pass an unquoted runtime string.
//!
//! The ONLY way to inject literal, unquoted shell text is a [`Frag`] — passed
//! to [`literal`][RemoteCmd::literal], [`push_literal`][RemoteCmd::push_literal]
//! or as [`arg_glued`][RemoteCmd::arg_glued]'s prefix/suffix — and a `Frag`
//! wraps only a `&'static str`.  A runtime-owned `String` cannot be passed, so
//! the classic "forgot to quote the last field" class of bugs is
//! unrepresentable.  A `Frag` is made with [`frag!`](crate::frag), which checks
//! the text at compile time.
//!
//! The builder is not optional: every [`SshRunner`] method takes a
//! `&RemoteCmd`, never a `&str`, so a `format!`-built command string cannot
//! reach a remote shell at all — the mismatch is a compile error.  The one
//! sanctioned unquoted path is [`operator_script`][RemoteCmd::operator_script],
//! which is named so it can be grepped.
//!
//! # Elevation
//!
//! A command that runs as root is built only through
//! [`ElevatedPattern::cmd`](crate::privileges::ElevatedPattern::cmd). The
//! builder enforces that in two layers:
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
//! builder. Those positions are closed by the remote-command construction
//! rules (fixed command shapes, quoted values) rather than by this check, and
//! two backstops cover what slips past: [`MockSshRunner`] rejects any
//! recorded command whose `sudo` invocation matches no declared pattern, and
//! a source scan in [`crate::privileges`] fails on a production string
//! literal outside the registry that would put `sudo` into a command.
//!
//! [`validate_identifier`] provides a strict allowlist check for
//! node/project/service/owner/group names, intended for use at config-parse
//! time.
//!
//! [`SshRunner`]: crate::ssh::SshRunner
//! [`MockSshRunner`]: crate::ssh::MockSshRunner

use crate::error::SshError;
use crate::privileges::{
    at_command_position, contains_elevation_token, elevation_invocation, is_elevation_program,
};
use crate::ssh::shell_quote;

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
/// A fragment naming the elevation program fails the build; declare the
/// command with [`elevated!`](crate::elevated) and start it with
/// [`ElevatedPattern::cmd`](crate::privileges::ElevatedPattern::cmd) instead.
#[macro_export]
macro_rules! frag {
    ($fragment:expr) => {
        const {
            match $crate::remote_cmd::Frag::new($fragment) {
                ::core::option::Option::Some(f) => f,
                ::core::option::Option::None => ::core::panic!(
                    "this RemoteCmd fragment would run sudo: declare the command with \
                     hlctrl_core::elevated! and build it with ElevatedPattern::cmd()"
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
        "{what} {value:?} rejected: it would run sudo, and an elevated command is built only \
         through hlctrl_core::privileges::ElevatedPattern::cmd()"
    ))
}

/// Reject a runtime value that would run the elevation program: its basename
/// is the program and it lands in command position
/// ([`at_command_position`], the rule [`check_registered`] applies to a
/// rendered command). The same value as an ordinary argument (a path that
/// happens to have that name) is accepted.
///
/// [`check_registered`]: crate::privileges::check_registered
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
/// - [`new`][Self::new], [`arg`][Self::arg], [`args`][Self::args], and
///   [`in_dir`][Self::in_dir] all shell-quote their input via [`shell_quote`].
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
    /// elevation program (bare or as a path): elevated commands are built only
    /// through
    /// [`ElevatedPattern::cmd`](crate::privileges::ElevatedPattern::cmd).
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

    /// Wrap a whole operator-authored shell command **verbatim**, unquoted.
    ///
    /// This is the one deliberate escape hatch in this type, and it exists for
    /// exactly one shape of input: a command the operator wrote in this
    /// project's own configuration and intends the remote `sh -c` to
    /// interpret as shell — `healthcheck.command` in a project's
    /// `deploy.json`, for instance, which is a shell pipeline by design.
    ///
    /// It is **never** valid for a value that arrived from an MCP request, a
    /// discovered object name, a compose label, or any other runtime input:
    /// nothing here is quoted, so the caller owns the entire shell text and
    /// every consequence of it.  Everything else builds through
    /// [`new`][Self::new] + [`push_literal`][Self::push_literal] + [`arg`][Self::arg].
    ///
    /// Named rather than implicit so `grep operator_script` enumerates every
    /// place in the workspace where unquoted text reaches a remote shell.
    pub fn operator_script(script: &str) -> Self {
        Self {
            parts: vec![script.to_string()],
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
    /// name the elevation program. Elevated commands are declared patterns,
    /// built only through
    /// [`ElevatedPattern::cmd`](crate::privileges::ElevatedPattern::cmd) and
    /// joined to the rest of a compound command with [`append`][Self::append].
    ///
    /// Use exclusively for shell operators and known-safe sub-commands:
    /// `"&&"`, `"||"`, `";"`, `"2>/dev/null"`, `"compose pull"`, etc.
    pub fn push_literal(mut self, fragment: Frag) -> Self {
        self.parts.push(fragment.as_str().to_string());
        self
    }

    /// The constructor behind
    /// [`ElevatedPattern::cmd`](crate::privileges::ElevatedPattern::cmd), and
    /// nothing else: it skips the `sudo` guards the public constructors apply.
    pub(crate) fn from_elevated_parts(parts: Vec<String>) -> Self {
        Self { parts }
    }

    /// Append every token of `other` to this command.
    ///
    /// For composing a command out of a shared, separately-built fragment
    /// without either half having to fall back to string formatting.  `other`
    /// was itself built through this API, so its tokens are already quoted.
    #[must_use]
    pub fn append(mut self, other: RemoteCmd) -> Self {
        self.parts.extend(other.parts);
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

    /// Append one token assembled from a literal prefix, a shell-quoted
    /// value, and a literal suffix, with **no separating spaces**.
    ///
    /// For the cases where shell punctuation has to abut a value —
    /// `sleep 60;`, `--filter=name=web` — and a plain
    /// [`push_literal`][Self::push_literal] / [`arg`][Self::arg] pair would
    /// emit a space between them.  Both `prefix` and `suffix` are [`Frag`]s,
    /// as for `push_literal`, so only the middle is runtime data and it is
    /// still shell-quoted.
    ///
    /// The elevation guard reads the **rendered** token in place: each `Frag`
    /// is checked on its own, but the value can complete a word one of them
    /// starts (`"su"` + `"do"`) or follow an operator one of them ends with
    /// (`"&& "` + `"sudo"`). A token with a word that would run the
    /// elevation program in command position is rejected; the same word in an
    /// argument position (`--name=sudo`) is accepted. The read is not
    /// quote-aware, so a value that itself holds an operator followed by the
    /// program's name is refused too.
    pub fn arg_glued(mut self, prefix: Frag, value: &str, suffix: Frag) -> Result<Self, SshError> {
        let quoted = shell_quote(value)?;
        let token = format!("{}{quoted}{}", prefix.as_str(), suffix.as_str());
        let before = preceding(&self.parts);
        let rendered = if before.is_empty() {
            token.clone()
        } else {
            format!("{before} {token}")
        };
        let from = rendered.len() - token.len();
        if elevation_invocation(&rendered, from).is_some() {
            return Err(elevation_rejected("glued argument", value));
        }
        self.parts.push(token);
        Ok(self)
    }

    /// Append a caller-supplied **operand** (a value, never a flag).
    ///
    /// Identical to [`arg`][Self::arg] except that a value beginning with
    /// `-` is rejected outright.  Quoting closes shell-metacharacter
    /// injection but does nothing about *flag* injection: `rm 'x'` is safe,
    /// `rm '-rf'` is not, because the target program parses the option after
    /// the shell has finished.  Emit [`push_literal(frag!("--"))`][Self::push_literal]
    /// before the first operand wherever the target program honours it, and
    /// use this method for every value that came from outside this codebase.
    pub fn operand(self, value: &str) -> Result<Self, SshError> {
        if value.starts_with('-') {
            return Err(SshError::Quote(format!(
                "invalid operand {value:?}: must not start with '-' (flag injection guard)"
            )));
        }
        self.arg(value)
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
    // operand — flag-injection guard
    // -----------------------------------------------------------------------

    /// Quoting closes shell-metacharacter injection but does nothing about a
    /// value the *target program* reads as an option, so an operand starting
    /// with `-` is refused at construction.
    #[test]
    fn operand_rejects_leading_dash() {
        for hostile in ["-rf", "--force", "--rmi=all", "-"] {
            let result = RemoteCmd::new("rm").unwrap().operand(hostile);
            assert!(
                result.is_err(),
                "operand {hostile:?} must be rejected as a flag"
            );
            match result.err().unwrap() {
                SshError::Quote(msg) => assert!(
                    msg.contains("flag injection"),
                    "error should name the guard; got: {msg:?}"
                ),
                other => panic!("expected SshError::Quote; got: {other:?}"),
            }
        }
    }

    #[test]
    fn operand_accepts_ordinary_values_and_quotes_them() {
        let cmd = RemoteCmd::new("cat")
            .unwrap()
            .operand("/srv/my app/compose.yml")
            .unwrap()
            .build();
        assert_eq!(cmd, "cat '/srv/my app/compose.yml'");
    }

    /// A dash anywhere but the front is a legitimate part of a name.
    #[test]
    fn operand_accepts_internal_dash() {
        let cmd = RemoteCmd::new("docker")
            .unwrap()
            .push_literal(frag!("inspect"))
            .operand("myapp-web-1")
            .unwrap()
            .build();
        assert_eq!(cmd, "docker inspect myapp-web-1");
    }

    /// A `--` separator plus `operand` is the documented pair: the separator
    /// ends the program's option parsing, the guard stops the value ever
    /// looking like an option in the first place.
    #[test]
    fn operand_after_double_dash_separator() {
        let cmd = RemoteCmd::new("rm")
            .unwrap()
            .push_literal(frag!("-f"))
            .push_literal(frag!("--"))
            .operand("/tmp/some file")
            .unwrap()
            .build();
        assert_eq!(cmd, "rm -f -- '/tmp/some file'");
    }

    // -----------------------------------------------------------------------
    // literal / append / arg_glued / to_command_string
    // -----------------------------------------------------------------------

    #[test]
    fn literal_opens_a_command_with_shell_syntax() {
        let cmd = RemoteCmd::literal(frag!("( echo"))
            .arg("hi")
            .unwrap()
            .build();
        assert_eq!(cmd, "( echo hi");
    }

    #[test]
    fn arg_glued_abuts_prefix_and_suffix_without_spaces() {
        let cmd = RemoteCmd::literal(frag!("while true; do sleep"))
            .arg_glued(frag!(""), "60", frag!(";"))
            .unwrap()
            .push_literal(frag!("done"))
            .build();
        assert_eq!(cmd, "while true; do sleep 60; done");
    }

    #[test]
    fn arg_glued_still_quotes_the_value() {
        let cmd = RemoteCmd::new("zfs")
            .unwrap()
            .push_literal(frag!("create -o"))
            .arg_glued(frag!("mountpoint="), "/srv/my app", frag!(""))
            .unwrap()
            .build();
        assert_eq!(cmd, "zfs create -o mountpoint='/srv/my app'");
    }

    #[test]
    fn append_concatenates_two_builders() {
        let tail = RemoteCmd::literal(frag!("-f")).arg("compose.yml").unwrap();
        let cmd = RemoteCmd::new("docker")
            .unwrap()
            .push_literal(frag!("compose"))
            .append(tail)
            .push_literal(frag!("up -d"))
            .build();
        assert_eq!(cmd, "docker compose -f compose.yml up -d");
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
        assert!(
            RemoteCmd::new("mkdir")
                .unwrap()
                .push_literal(frag!("-p --"))
                .operand("/srv/sudo")
                .is_ok()
        );
        assert!(
            RemoteCmd::literal(frag!("-f"))
                .arg_glued(frag!("--name="), "sudo", frag!(""))
                .is_ok()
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
        // Glued to the previous token: `sleep 60; sudo`.
        quote_err(
            RemoteCmd::literal(frag!("sleep"))
                .arg_glued(frag!(""), "60", frag!(";"))
                .unwrap()
                .arg("sudo"),
        );
        quote_err(RemoteCmd::literal(frag!("&&")).arg_glued(frag!(""), "sudo", frag!("")));
    }

    /// The glue cannot assemble an invocation the parts would not be allowed
    /// to make on their own: an operator in the prefix puts the value in
    /// command position, and a prefix can complete the program's name.
    #[test]
    fn arg_glued_checks_the_rendered_token() {
        // `&& ` + "sudo": the value follows an operator inside the token.
        let msg = quote_err(RemoteCmd::new("true").unwrap().arg_glued(
            frag!("&& "),
            "sudo",
            frag!(" zfs"),
        ));
        assert!(msg.contains("would run sudo"), "{msg}");
        quote_err(RemoteCmd::new("true").unwrap().arg_glued(
            frag!("; "),
            "/usr/bin/sudo",
            frag!(""),
        ));
        // "su" + "do": the prefix completes the word, at the start of the
        // command or after an operator.
        quote_err(RemoteCmd::literal(frag!("&&")).arg_glued(frag!("su"), "do", frag!("")));
        quote_err(RemoteCmd::literal(frag!("x;")).arg_glued(frag!("/usr/bin/su"), "do", frag!("")));
        quote_err(RemoteCmd::literal(frag!("true;")).arg_glued(frag!(""), "su", frag!("do")));

        // Legitimate glued values, including the word in argument position.
        let cmd = RemoteCmd::new("docker")
            .unwrap()
            .push_literal(frag!("run"))
            .arg_glued(frag!("--name="), "sudo", frag!(""))
            .unwrap()
            .arg_glued(frag!("--label=su"), "do", frag!(""))
            .unwrap()
            .push_literal(frag!("img"))
            .build();
        assert_eq!(cmd, "docker run --name=sudo --label=sudo img");
        assert_eq!(
            RemoteCmd::new("sleep")
                .unwrap()
                .arg_glued(frag!(""), "60", frag!(";"))
                .unwrap()
                .push_literal(frag!("echo done"))
                .build(),
            "sleep 60; echo done"
        );
    }

    /// The escape hatch is verbatim by design; the test pins that so a future
    /// change to it is a deliberate one.
    #[test]
    fn operator_script_is_verbatim() {
        let script = "curl -fsS localhost:8080/health | grep -q ok";
        assert_eq!(RemoteCmd::operator_script(script).build(), script);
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
