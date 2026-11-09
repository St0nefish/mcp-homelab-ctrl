//! Variables in the paths compose reads before it renders (§10.2): an
//! `env_file`, `label_file`, `include` (its `path`, `project_directory` and
//! `env_file`) or `extends.file` written with `${VAR}`.
//!
//! The pre-check reads these paths from the raw YAML, before compose has
//! interpolated anything. [`resolve`] substitutes the variables the way
//! compose does, from the project's own env files only, and the bind check
//! then judges the resolved path exactly as if it had been written literally
//! ([`super::extract::Interp::Resolved`]). What cannot be resolved the same
//! way compose would stays `interpolated`, naming why
//! ([`super::extract::Interp::Unresolved`]).
//!
//! # Where values come from
//!
//! - A `-f` file, and every file it reaches through `extends`: the project's
//!   `.env` ([`Env::project`]), the file compose reads by default with
//!   `--project-directory .`. The helper passes compose no `--env-file`.
//! - A file reached through `include`: the including file's values, then the
//!   include's own env files (its `env_file` list, later files first, or by
//!   default the `.env` of its project directory) for a variable the including
//!   file does not set ([`Env::beneath`]). Compose merges them that way
//!   (`compose-go` `loader/include.go`: `environment.Clone().Merge(envFromFile)`,
//!   and `Mapping.Merge` keeps a key already set), so `${PROJECT_BASE_PATH}` in
//!   an included file resolves to the including project's value.
//!
//! Compose's own process environment is set by the helper (`exec::base_env`)
//! and wins over every env file, so a variable it holds, or any `COMPOSE_*` or
//! `DOCKER_*` name compose and the docker CLI read from it, is never taken
//! from a file: it stays unresolved. An env file is read through the same
//! no-symlink, regular-file open as a compose file, and only from inside the
//! project directory; one compose would read that the helper cannot leaves
//! every variable it might set unresolved. A value is taken only in a form
//! that means the same to every reader ([`crate::env::env_value`]: no `$`,
//! quote, `\` or comment inside), so a value compose would expand further is
//! never guessed at.
//!
//! # Syntax
//!
//! `${VAR}`, `$VAR`, `${VAR:-default}` (unset or empty), `${VAR-default}`
//! (unset) and `$$` (a literal `$`). Every other form is refused:
//! `${VAR:?err}`, `${VAR?err}`, `${VAR:+alt}`, `${VAR+alt}`, a default
//! holding `$` (nested expansion), a `$` followed by anything but a name or
//! `{`, and an unclosed `${`. An unset variable with no default is refused
//! too, where compose would warn and substitute an empty string.
//!
//! Only these path positions are resolved; the resolved path is what the
//! check reports, so a value placed in `.env` and used in a path is shown as
//! part of that path.

use std::fmt;

use crate::env::{EnvEditError, EnvKey, env_value};

use super::extract::{HostPath, Interp};

/// The variables the helper sets in compose's own environment
/// (`exec::base_env` for docker, and `EnvExtra`): compose takes them from
/// there, never from an env file.
pub const HELPER_ENV: &[&str] = &["PATH", "LANG", "HOME", "DOCKER_CONFIG", "DOCKER_CLI_HINTS"];

/// One env file a set of variables is read from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Layer {
    /// The file's text.
    Text(String),
    /// A file compose reads that the helper could not: why (never its
    /// content).
    Unreadable(String),
}

/// The env files a compose file's variables come from, the one that wins
/// first.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Env {
    layers: Vec<Layer>,
}

/// Why a path's variables were not resolved. Names variables and forms,
/// never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unresolved {
    /// Set nowhere, with no default.
    Unset(String),
    /// Held by compose's own process environment.
    ProcessEnv(String),
    /// An env file that might set it could not be read.
    Unreadable { name: String, why: String },
    /// Its value is not in a form read the same way by every reader.
    Value { name: String, why: String },
    /// A form compose resolves in a way the helper does not reproduce.
    Form(String),
}

impl fmt::Display for Unresolved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unset(name) => write!(f, "{name} unset"),
            Self::ProcessEnv(name) => {
                write!(f, "{name} is compose's own environment, not the project's")
            }
            Self::Unreadable { name, why } => write!(f, "{name} unknown: {why}"),
            Self::Value { name, why } => write!(f, "{name} unknown: {why}"),
            Self::Form(form) => write!(f, "{form} is not resolved"),
        }
    }
}

impl Env {
    /// The project's `.env`: its text, `None` when it does not exist, or why
    /// it could not be read.
    pub fn project(dotenv: Result<Option<String>, String>) -> Self {
        match dotenv {
            Ok(Some(text)) => Self {
                layers: vec![Layer::Text(text)],
            },
            Ok(None) => Self::default(),
            Err(why) => Self {
                layers: vec![Layer::Unreadable(why)],
            },
        }
    }

    /// One env file's text.
    #[cfg(test)]
    pub fn text(text: &str) -> Self {
        Self::project(Ok(Some(text.to_string())))
    }

    /// An included file's environment: `self` (the including file's), then
    /// `lower` (the include's env files, the one that wins first) for what
    /// `self` does not set.
    #[must_use]
    pub fn beneath(&self, lower: Vec<Layer>) -> Self {
        let mut layers = self.layers.clone();
        layers.extend(lower);
        Self { layers }
    }

    /// The value of `name`: `None` when no file sets it.
    fn lookup(&self, name: &str) -> Result<Option<&str>, Unresolved> {
        if HELPER_ENV.contains(&name) || name.starts_with("COMPOSE_") || name.starts_with("DOCKER_")
        {
            return Err(Unresolved::ProcessEnv(name.to_string()));
        }
        let key = EnvKey::parse(name).map_err(|_| Unresolved::Form(format!("${{{name}}}")))?;
        for layer in &self.layers {
            match layer {
                Layer::Unreadable(why) => {
                    return Err(Unresolved::Unreadable {
                        name: name.to_string(),
                        why: why.clone(),
                    });
                }
                Layer::Text(text) => match env_value(text, &key) {
                    Ok(Some(v)) => return Ok(Some(v)),
                    Ok(None) => {}
                    Err(EnvEditError::EmptyValue { .. }) => return Ok(Some("")),
                    Err(e) => {
                        return Err(Unresolved::Value {
                            name: name.to_string(),
                            why: e.to_string(),
                        });
                    }
                },
            }
        }
        Ok(None)
    }
}

/// Whether `c` may continue a variable name.
fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The length of the variable name `s` starts with (`[_A-Za-z][_A-Za-z0-9]*`),
/// 0 when it starts with none.
fn name_len(s: &str) -> usize {
    if !s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        return 0;
    }
    s.find(|c: char| !name_char(c)).unwrap_or(s.len())
}

/// `s` with its variables substituted from `env`, as compose substitutes
/// them; the forms the module documents are refused.
///
/// # Errors
///
/// [`Unresolved`]: the first variable or form that could not be resolved.
pub fn substitute(s: &str, env: &Env) -> Result<String, Unresolved> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('$') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        if let Some(r) = after.strip_prefix('$') {
            out.push('$');
            rest = r;
            continue;
        }
        if let Some(body) = after.strip_prefix('{') {
            let Some(end) = body.find('}') else {
                return Err(Unresolved::Form(format!("${{{body}")));
            };
            let expr = &body[..end];
            let form = || Unresolved::Form(format!("${{{expr}}}"));
            if expr.contains(['$', '{']) {
                return Err(form());
            }
            let n = name_len(expr);
            if n == 0 {
                return Err(form());
            }
            let (name, op) = expr.split_at(n);
            let value = match op {
                "" => env
                    .lookup(name)?
                    .ok_or_else(|| Unresolved::Unset(name.to_string()))?,
                _ if op.starts_with(":-") => match env.lookup(name)? {
                    Some(v) if !v.is_empty() => v,
                    _ => &op[2..],
                },
                _ if op.starts_with('-') => env.lookup(name)?.unwrap_or(&op[1..]),
                _ => return Err(form()),
            };
            out.push_str(value);
            rest = &body[end + 1..];
            continue;
        }
        let n = name_len(after);
        if n == 0 {
            let shown: String = after.chars().take(1).collect();
            return Err(Unresolved::Form(format!("${shown}")));
        }
        let name = &after[..n];
        let value = env
            .lookup(name)?
            .ok_or_else(|| Unresolved::Unset(name.to_string()))?;
        out.push_str(value);
        rest = &after[n..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Resolve a raw path's variables from `env` in place: the path becomes the
/// resolved one and [`HostPath::interp`] keeps the path as written, or the
/// path stays as written with why it was not resolved. A path that is not
/// raw, or holds no `$`, is left alone.
pub fn resolve(hp: &mut HostPath, env: &Env) {
    if !hp.raw || !hp.path.contains('$') {
        return;
    }
    hp.interp = Some(match substitute(&hp.path, env) {
        Ok(p) => Interp::Resolved {
            written: std::mem::replace(&mut hp.path, p),
        },
        Err(e) => Interp::Unresolved { why: e.to_string() },
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sub(s: &str, dotenv: &str) -> Result<String, String> {
        substitute(s, &Env::text(dotenv)).map_err(|e| e.to_string())
    }

    #[test]
    fn the_supported_forms_resolve_as_compose_resolves_them() {
        let env = "A=/p/web\nE=\nQ='/quoted dir'\n";
        for (written, want) in [
            ("${A}/x.env", "/p/web/x.env"),
            ("$A/x.env", "/p/web/x.env"),
            ("$A", "/p/web"),
            ("${A:-/d}/x", "/p/web/x"),
            ("${U:-/d}/x", "/d/x"),
            ("${E:-/d}/x", "/d/x"),
            ("${A-/d}/x", "/p/web/x"),
            ("${U-/d}/x", "/d/x"),
            // Set but empty: `-` keeps the empty value.
            ("${E-/d}/x", "/x"),
            ("${E}/x", "/x"),
            ("/a/$$b", "/a/$b"),
            ("$$A", "$A"),
            ("${Q}/x", "/quoted dir/x"),
            ("$A.env", "/p/web.env"),
            ("no variables", "no variables"),
        ] {
            assert_eq!(sub(written, env), Ok(want.to_string()), "{written}");
        }
    }

    #[test]
    fn every_other_form_is_refused_naming_it() {
        let env = "A=/p/web\n";
        for (written, want) in [
            ("${A:?err}/x", "${A:?err} is not resolved"),
            ("${A?err}/x", "${A?err} is not resolved"),
            ("${A:+alt}/x", "${A:+alt} is not resolved"),
            ("${A+alt}/x", "${A+alt} is not resolved"),
            ("${U:-${A}}/x", "${U:-${A} is not resolved"),
            ("${U:-$A}/x", "${U:-$A} is not resolved"),
            ("${A", "${A is not resolved"),
            ("${}/x", "${} is not resolved"),
            ("${1A}/x", "${1A} is not resolved"),
            ("$(cmd)/x", "$( is not resolved"),
            ("$/x", "$/ is not resolved"),
            ("x$", "$ is not resolved"),
            ("${A[0]}", "${A[0]} is not resolved"),
        ] {
            assert_eq!(sub(written, env), Err(want.to_string()), "{written}");
        }
    }

    #[test]
    fn an_unset_variable_with_no_default_is_refused_by_name() {
        assert_eq!(
            sub("${PROJECT_BASE_PATH}/x.env", ""),
            Err("PROJECT_BASE_PATH unset".into())
        );
        assert_eq!(sub("$U/x", "A=1\n"), Err("U unset".into()));
    }

    /// Compose's own environment wins over every env file: what the helper
    /// sets there, and the names compose and the docker CLI read from it,
    /// are never taken from `.env`.
    #[test]
    fn compose_s_own_environment_is_never_read_from_a_file() {
        for name in [
            "HOME",
            "PATH",
            "DOCKER_CONFIG",
            "COMPOSE_FILE",
            "DOCKER_HOST",
        ] {
            let got = sub(&format!("${{{name}}}/x"), &format!("{name}=/p\n"));
            assert_eq!(
                got,
                Err(format!(
                    "{name} is compose's own environment, not the project's"
                ))
            );
        }
        // Even with a default.
        assert!(sub("${HOME:-/d}/x", "").is_err());
    }

    /// `HELPER_ENV` covers what the helper sets in every compose child.
    #[test]
    fn helper_env_covers_the_child_environment() {
        use crate::exec::{EnvExtra, Program};
        use crate::proto::ops::Platform;
        for platform in [Platform::Debian, Platform::Nixos] {
            for (k, _) in crate::exec::cmd::base_env(Program::Docker, platform) {
                assert!(HELPER_ENV.contains(&k), "{k}");
            }
        }
        // Every `EnvExtra`: an exhaustive match, so a new one fails the build
        // until it is listed here.
        let extras = |e: EnvExtra| match e {
            EnvExtra::DockerCliHintsOff => [EnvExtra::DockerCliHintsOff],
        };
        for extra in extras(EnvExtra::DockerCliHintsOff) {
            assert!(HELPER_ENV.contains(&extra.pair().0));
        }
    }

    /// A value compose would read differently from `env_value`'s literal one
    /// (an expansion, an inline comment, surrounding whitespace) and a file
    /// that does not parse leave the variable unresolved, naming why.
    #[test]
    fn a_value_not_read_verbatim_is_refused() {
        for dotenv in [
            "A=${B}/x\n",
            "A=\"$B\"\n",
            "A=/p #c\n",
            "A= /p\n",
            "A=/p\nA=/q\n",
            "not an assignment\n",
        ] {
            let got = sub("${A}/x", dotenv);
            assert!(
                got.as_ref().is_err_and(|e| e.starts_with("A unknown: ")),
                "{dotenv:?}: {got:?}"
            );
        }
    }

    /// An included file's environment: the including file's values win, the
    /// include's own env file supplies the rest; an unreadable one leaves
    /// what it might set unknown.
    #[test]
    fn the_including_file_s_values_win() {
        let parent = Env::text("PROJECT_BASE_PATH=/p/web\n");
        let child = parent.beneath(vec![Layer::Text(
            "PROJECT_BASE_PATH=/elsewhere\nONLY=/c\n".into(),
        )]);
        assert_eq!(
            substitute("${PROJECT_BASE_PATH}/child/x.env", &child),
            Ok("/p/web/child/x.env".into())
        );
        assert_eq!(substitute("${ONLY}/x", &child), Ok("/c/x".into()));
        let blind = parent.beneath(vec![Layer::Unreadable("x.env is a symlink".into())]);
        assert_eq!(
            substitute("${PROJECT_BASE_PATH}/x", &blind),
            Ok("/p/web/x".into())
        );
        assert_eq!(
            substitute("${ONLY}/x", &blind).map_err(|e| e.to_string()),
            Err("ONLY unknown: x.env is a symlink".into())
        );
    }

    #[test]
    fn resolve_keeps_the_written_path() {
        let mut hp = HostPath::new(
            Some("app"),
            crate::proto::docker_ops::HostPathKind::EnvFile,
            "${A}/x.env",
            true,
        );
        hp.raw = true;
        resolve(&mut hp, &Env::text("A=/p\n"));
        assert_eq!(hp.path, "/p/x.env");
        assert_eq!(
            hp.interp,
            Some(Interp::Resolved {
                written: "${A}/x.env".into()
            })
        );
        assert!(!hp.uninterpolated());
        let mut hp = HostPath::new(
            Some("app"),
            crate::proto::docker_ops::HostPathKind::EnvFile,
            "${A}/x.env",
            true,
        );
        hp.raw = true;
        resolve(&mut hp, &Env::default());
        assert_eq!(hp.path, "${A}/x.env");
        assert!(hp.uninterpolated());
    }
}
