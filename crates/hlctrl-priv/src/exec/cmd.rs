//! The command builder (§6.5 "Argv").
//!
//! An argv is built from exactly two sources:
//!
//! - static fragments, `&'static str` ([`Cmd::lit`]): the verb, flags and
//!   fixed words. Only code can write one.
//! - typed values ([`Cmd::arg`]) that convert through the sealed
//!   [`ArgValue`] trait into **one** argv element each. A caller value is a
//!   validated newtype long before it gets here.
//!
//! No value is ever concatenated into another element, and there is no
//! shell. A value whose element would start with `-` is refused unless it
//! is an operand after a `--` this builder emitted ([`Cmd::end_of_options`]).
//! A path reaches a child only as `/proc/self/fd/N` for an fd the helper
//! resolved ([`Cmd::fd_path`], [`Cmd::fd_child`]); exactly those fds are
//! inherited.

use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

use super::program::{Program, ResolvedProgram};
use crate::proto::ops::Platform;

/// The sealing trait: only this crate can make a type an [`ArgValue`].
/// A later op's newtype (`SnapshotName`, `ImageRef`, a full container id, a
/// `k=v` property assignment, …) implements both next to its definition;
/// a composite element such as `<k>=<v>` is one validated value type whose
/// `to_arg` does the joining, never a `format!` at the call site.
pub(crate) mod sealed {
    pub trait Sealed {}
}

/// A typed value that becomes exactly one argv element.
pub trait ArgValue: sealed::Sealed {
    /// The element. It must not contain NUL; the builder checks.
    fn to_arg(&self) -> Cow<'_, OsStr>;
}

macro_rules! str_arg {
    ($($t:ty),* $(,)?) => {$(
        impl sealed::Sealed for $t {}
        impl ArgValue for $t {
            fn to_arg(&self) -> Cow<'_, OsStr> {
                Cow::Borrowed(OsStr::new(self.as_str()))
            }
        }
    )*};
}

str_arg!(
    crate::proto::types::ProjectName,
    crate::proto::types::ServiceName,
    crate::proto::types::LockName,
    crate::proto::kube_ops::Namespace,
    crate::proto::kube_ops::PodName,
    crate::proto::kube_ops::WorkloadName,
    crate::proto::kube_ops::KubeContainerName,
);

impl sealed::Sealed for crate::path::DatasetName {}
impl ArgValue for crate::path::DatasetName {
    fn to_arg(&self) -> Cow<'_, OsStr> {
        Cow::Owned(OsString::from(self.to_string()))
    }
}

macro_rules! int_arg {
    ($($t:ty),* $(,)?) => {$(
        impl sealed::Sealed for $t {}
        impl ArgValue for $t {
            fn to_arg(&self) -> Cow<'_, OsStr> {
                Cow::Owned(OsString::from(self.to_string()))
            }
        }
    )*};
}

// Unsigned only: a number never starts with `-`.
int_arg!(u8, u16, u32, u64, usize);

/// Why a value could not become an argv element. The value itself is not
/// kept: it may be sensitive.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArgvError {
    #[error("argv element {index} for {program} starts with `-` outside operand position")]
    LeadingDash { program: Program, index: usize },
    #[error("argv element {index} for {program} contains NUL")]
    Nul { program: Program, index: usize },
    #[error("argv element {index} for {program} is empty")]
    Empty { program: Program, index: usize },
    #[error("argv element {index} for {program} is not a single path component")]
    NotAComponent { program: Program, index: usize },
    #[error("fd {fd} cannot be passed to {program}: only fds above 2 are inherited by number")]
    LowFd { program: Program, fd: RawFd },
}

/// An extra environment variable an op may choose (§3.5). The base
/// environment ([`base_env`]) is always set; nothing is inherited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvExtra {
    /// `DOCKER_CLI_HINTS=false`: no "What's next" hints in docker output.
    DockerCliHintsOff,
}

impl EnvExtra {
    pub(crate) fn pair(self) -> (&'static str, &'static str) {
        match self {
            EnvExtra::DockerCliHintsOff => ("DOCKER_CLI_HINTS", "false"),
        }
    }
}

/// The child `PATH` for `platform` (§6.5).
pub const fn child_path(platform: Platform) -> &'static str {
    match platform {
        Platform::Debian => "/usr/sbin:/usr/bin:/sbin:/bin",
        Platform::Nixos => "/run/current-system/sw/bin",
    }
}

/// The environment every child of `program` starts with (§3.5, §6.5):
/// `PATH` fixed per platform, `LANG=C.UTF-8`, `HOME=/root`, and for docker
/// `DOCKER_CONFIG=/root/.docker`, which pins the CLI's config and
/// `cli-plugins` search to root's own directory (see [`Program::Docker`]);
/// for git [`GIT_ENV`].
pub fn base_env(program: Program, platform: Platform) -> Vec<(&'static str, &'static str)> {
    let mut env = vec![
        ("PATH", child_path(platform)),
        ("LANG", "C.UTF-8"),
        ("HOME", "/root"),
    ];
    match program {
        Program::Docker => env.push(("DOCKER_CONFIG", "/root/.docker")),
        Program::Git => env.extend_from_slice(&GIT_ENV),
        Program::Zfs
        | Program::Zpool
        | Program::Btrfs
        | Program::Curl
        | Program::Systemctl
        | Program::Sanoid
        | Program::SshKeygen
        | Program::NvidiaSmi
        | Program::K3s
        | Program::StagedHelper => {}
    }
    env
}

/// What every git child gets on top of the base: no system or global
/// configuration (only the repository's own and the command's `-c`
/// settings apply), and never a credential prompt.
pub const GIT_ENV: [(&str, &str); 3] = [
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("GIT_TERMINAL_PROMPT", "0"),
];

/// Where an element came from, for the redacted summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    Static,
    Value,
    Sensitive,
    Fd,
}

#[derive(Clone)]
struct Element {
    value: OsString,
    origin: Origin,
}

/// One command: a resolved program, its argv, the fds it inherits and its
/// cwd. Build it, then run it with [`Cmd::capture`], [`Cmd::stream`] or
/// [`Cmd::interactive`].
///
/// `Debug` prints the redacted summary, never a sensitive element.
#[derive(Clone)]
pub struct Cmd<'a> {
    pub(super) program: &'a ResolvedProgram,
    elements: Vec<Element>,
    end_of_options: bool,
    pub(super) keep_fds: Vec<BorrowedFd<'a>>,
    pub(super) no_network: bool,
    pub(super) cwd: Option<BorrowedFd<'a>>,
    pub(super) file_size_max: Option<u64>,
    extras: Vec<EnvExtra>,
}

impl std::fmt::Debug for Cmd<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cmd")
            .field("program", &self.program.program())
            .field("argv", &self.summary())
            .field("keep_fds", &self.keep_fds)
            .field("cwd", &self.cwd)
            .finish()
    }
}

impl<'a> Cmd<'a> {
    /// A command running `program`, with an empty argv (argv\[0\] is the
    /// program's resolved path), stdin `/dev/null`, cwd `/`.
    pub fn new(program: &'a ResolvedProgram) -> Self {
        Self {
            program,
            elements: Vec::new(),
            end_of_options: false,
            keep_fds: Vec::new(),
            cwd: None,
            no_network: false,
            file_size_max: None,
            extras: Vec::new(),
        }
    }

    pub fn program(&self) -> Program {
        self.program.program()
    }

    /// Append a static fragment: a verb, a flag, a fixed word. `"--"` is
    /// the same as [`end_of_options`](Self::end_of_options).
    ///
    /// # Panics
    ///
    /// When `s` contains NUL — a static fragment with one is a bug in the
    /// op, not something a caller can cause.
    #[must_use]
    pub fn lit(mut self, s: &'static str) -> Self {
        assert!(!s.contains('\0'), "a static argv fragment contains NUL");
        if s == "--" {
            self.end_of_options = true;
        }
        self.elements.push(Element {
            value: OsString::from(s),
            origin: Origin::Static,
        });
        self
    }

    /// [`lit`](Self::lit) for each fragment, in order.
    #[must_use]
    pub fn lits(self, fragments: &[&'static str]) -> Self {
        fragments.iter().fold(self, |c, s| c.lit(s))
    }

    /// Emit `--`: every later value is an operand and may start with `-`.
    /// Only the first call emits; the option section ends once.
    #[must_use]
    pub fn end_of_options(self) -> Self {
        if self.end_of_options {
            self
        } else {
            self.lit("--")
        }
    }

    /// Whether `--` has been emitted.
    pub fn in_operands(&self) -> bool {
        self.end_of_options
    }

    /// Append one typed value as one element.
    ///
    /// # Errors
    ///
    /// [`ArgvError::LeadingDash`] for an element starting with `-` before
    /// `--`; [`ArgvError::Nul`]; [`ArgvError::Empty`].
    pub fn arg<V: ArgValue + ?Sized>(self, v: &V) -> Result<Self, ArgvError> {
        self.push_value(v.to_arg().into_owned(), Origin::Value)
    }

    /// [`arg`](Self::arg), with the element marked sensitive: it is
    /// replaced by `<redacted>` in every summary and error, and its bytes
    /// are masked in any stderr excerpt.
    ///
    /// # Errors
    ///
    /// As [`arg`](Self::arg).
    pub fn arg_sensitive<V: ArgValue + ?Sized>(self, v: &V) -> Result<Self, ArgvError> {
        self.push_value(v.to_arg().into_owned(), Origin::Sensitive)
    }

    /// `flag` then `v`: an option with its value (`-o name`, `--tail 50`).
    /// The value is a separate element and must not start with `-`.
    ///
    /// # Errors
    ///
    /// As [`arg`](Self::arg).
    pub fn opt<V: ArgValue + ?Sized>(self, flag: &'static str, v: &V) -> Result<Self, ArgvError> {
        self.lit(flag).arg(v)
    }

    /// Each value in turn.
    ///
    /// # Errors
    ///
    /// As [`arg`](Self::arg), at the first value refused.
    pub fn args<'v, V: ArgValue + 'v>(
        self,
        values: impl IntoIterator<Item = &'v V>,
    ) -> Result<Self, ArgvError> {
        values.into_iter().try_fold(self, |c, v| c.arg(v))
    }

    fn push_value(mut self, value: OsString, origin: Origin) -> Result<Self, ArgvError> {
        let index = self.elements.len();
        let program = self.program();
        let bytes = value.as_bytes();
        if bytes.is_empty() {
            return Err(ArgvError::Empty { program, index });
        }
        if bytes.contains(&0) {
            return Err(ArgvError::Nul { program, index });
        }
        if bytes[0] == b'-' && !self.end_of_options {
            return Err(ArgvError::LeadingDash { program, index });
        }
        self.elements.push(Element { value, origin });
        Ok(self)
    }

    fn keep(&mut self, fd: BorrowedFd<'a>) -> Result<RawFd, ArgvError> {
        let raw = fd.as_raw_fd();
        if raw <= 2 {
            return Err(ArgvError::LowFd {
                program: self.program(),
                fd: raw,
            });
        }
        if !self.keep_fds.iter().any(|k| k.as_raw_fd() == raw) {
            self.keep_fds.push(fd);
        }
        Ok(raw)
    }

    /// Append `/proc/self/fd/N` for `fd`, which the helper resolved, and
    /// keep `fd` open across the exec under the same number (§6.5). The
    /// element starts with `/`, so it is valid in any position.
    ///
    /// # Errors
    ///
    /// [`ArgvError::LowFd`] for fd 0, 1 or 2.
    pub fn fd_path(mut self, fd: BorrowedFd<'a>) -> Result<Self, ArgvError> {
        let raw = self.keep(fd)?;
        self.elements.push(Element {
            value: OsString::from(format!("/proc/self/fd/{raw}")),
            origin: Origin::Fd,
        });
        Ok(self)
    }

    /// Append `/proc/self/fd/N/<name>`: a not-yet-existing entry `name`
    /// directly inside the directory `dir` (e.g. a snapshot's target). `name`
    /// must be one path component: non-empty, no `/`, not `.` or `..`.
    ///
    /// # Errors
    ///
    /// [`ArgvError::NotAComponent`], [`ArgvError::Nul`],
    /// [`ArgvError::LowFd`].
    pub fn fd_child<V: ArgValue + ?Sized>(
        mut self,
        dir: BorrowedFd<'a>,
        name: &V,
    ) -> Result<Self, ArgvError> {
        let index = self.elements.len();
        let program = self.program();
        let name = name.to_arg();
        let b = name.as_bytes();
        if b.contains(&0) {
            return Err(ArgvError::Nul { program, index });
        }
        if b.is_empty() || b.contains(&b'/') || b == b"." || b == b".." {
            return Err(ArgvError::NotAComponent { program, index });
        }
        let raw = self.keep(dir)?;
        let mut value = format!("/proc/self/fd/{raw}/").into_bytes();
        value.extend_from_slice(b);
        self.elements.push(Element {
            value: OsString::from_vec(value),
            origin: Origin::Fd,
        });
        Ok(self)
    }

    /// Run the child with `dir` (a resolved directory fd) as its cwd, via
    /// `fchdir` between fork and exec, instead of `/`.
    ///
    /// Compose uses this (§6.5 "cwd"): `--project-directory .` and `-f
    /// <name>` relative to the project directory make compose name the
    /// project by its **real** path (Go's `os.Getwd` asks the kernel, and
    /// `PWD` is not set), so `com.docker.compose.project.working_dir` and
    /// `…config_files` labels and relative bind sources are real host
    /// paths. A `/proc/self/fd/N` project directory would instead reach
    /// dockerd verbatim, where it names dockerd's own fd.
    ///
    /// The fd itself is not inherited.
    #[must_use]
    pub fn cwd(mut self, dir: BorrowedFd<'a>) -> Self {
        self.cwd = Some(dir);
        self
    }

    /// Run the child in a network namespace of its own, with no interface up:
    /// it can reach nothing.
    #[must_use]
    pub fn no_network(mut self) -> Self {
        self.no_network = true;
        self
    }

    /// Bound every file the child writes to `max` bytes with `RLIMIT_FSIZE`,
    /// set between fork and exec (core dumps are switched off with it, so a
    /// killed child leaves none). The kernel enforces it on whatever the
    /// program does, whatever its version: a write past `max` ends the child
    /// with `SIGXFSZ`. Use it where a program writes to a file the helper
    /// cannot count (a download into a staged file).
    #[must_use]
    pub fn file_size_limit(mut self, max: u64) -> Self {
        self.file_size_max = Some(max);
        self
    }

    /// Add an op-chosen environment variable.
    #[must_use]
    pub fn env(mut self, extra: EnvExtra) -> Self {
        if !self.extras.contains(&extra) {
            self.extras.push(extra);
        }
        self
    }

    /// The child's whole environment, in order.
    pub fn environment(&self) -> Vec<(&'static str, &'static str)> {
        let mut env = base_env(self.program(), self.program.platform());
        env.extend(self.extras.iter().map(|e| e.pair()));
        env
    }

    /// The argv after argv\[0\], as passed to the child.
    pub(super) fn argv(&self) -> impl Iterator<Item = &OsStr> {
        self.elements.iter().map(|e| e.value.as_os_str())
    }

    /// The argv with every sensitive element replaced by `<redacted>`:
    /// what logs and error data show.
    pub fn summary(&self) -> ArgvSummary {
        ArgvSummary(
            self.elements
                .iter()
                .take(ArgvSummary::MAX_ELEMENTS)
                .map(|e| match e.origin {
                    Origin::Sensitive => REDACTED.to_string(),
                    Origin::Static | Origin::Value | Origin::Fd => {
                        let s = e.value.to_string_lossy();
                        s.chars().take(ArgvSummary::MAX_ELEMENT_CHARS).collect()
                    }
                })
                .chain((self.elements.len() > ArgvSummary::MAX_ELEMENTS).then(|| "…".to_string()))
                .collect(),
        )
    }

    /// The bytes of every sensitive element, for masking stderr.
    pub(super) fn sensitive_values(&self) -> Vec<&[u8]> {
        self.elements
            .iter()
            .filter(|e| e.origin == Origin::Sensitive)
            .map(|e| e.value.as_bytes())
            .collect()
    }
}

/// What replaces a sensitive element.
pub const REDACTED: &str = "<redacted>";

/// A bounded, redacted rendering of an argv (without argv\[0\]), for error
/// data and logs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ArgvSummary(pub Vec<String>);

impl ArgvSummary {
    /// At most this many elements are shown, then `…`.
    pub const MAX_ELEMENTS: usize = 64;
    /// Each element is cut to this many characters.
    pub const MAX_ELEMENT_CHARS: usize = 256;
}

impl std::fmt::Display for ArgvSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.join(" "))
    }
}
