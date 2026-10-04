//! The registry of every command this project runs under `sudo`.
//!
//! A privileged command is a **declared object**: an [`ElevatedPattern`],
//! declared with [`elevated!`](crate::elevated) next to the code that uses it,
//! and collected at link time into [`ELEVATED_PATTERNS`]. There is no central
//! list to remember to edit, and no other way to obtain a `sudo` command:
//!
//! - [`ElevatedPattern::cmd`] is the only constructor of a [`RemoteCmd`] that
//!   starts with `sudo`.
//! - Every unquoted fragment of a [`RemoteCmd`] is a
//!   [`Frag`](crate::remote_cmd::Frag) made by [`frag!`](crate::frag), which
//!   fails the **build** when the text names `sudo` (bare or as a path), so
//!   no static fragment can splice in an undeclared elevated command. A
//!   pattern's fixed words are `Frag`s too, checked the same way.
//! - [`RemoteCmd::new`] and the value methods return
//!   [`SshError::Quote`](crate::SshError::Quote) for a runtime value that
//!   would run `sudo` (its basename is `sudo` and it lands in command
//!   position); the same name as an ordinary argument is accepted.
//!   [`RemoteCmd::operator_script`] is not checked at construction: it wraps
//!   operator-authored shell from this project's own config verbatim, never a
//!   command this code composes. The test runners still see what it renders:
//!   [`MockSshRunner`](crate::ssh::MockSshRunner) checks every command it
//!   records, an operator script included, against the registry
//!   ([`assert_registered`]), and the local-shell test runner refuses any
//!   command that would run `sudo` at all. Against a real node nothing checks
//!   it.
//! - Rust cannot see inside shell text, so a runtime string handed to a
//!   program that runs it (an `sh -c` argument, an rsync `--rsync-path`) is
//!   beyond these checks; the remote-command construction rules close those
//!   positions. As backstops, tests assert the registry's shape, pin its id
//!   list, check that every `sudo` command a
//!   [`MockSshRunner`](crate::ssh::MockSshRunner) records matches a declared
//!   pattern, and scan the workspace's production sources outside this module
//!   for a string literal that would put `sudo` into a command (in command
//!   position, in an rsync `--rsync-path`, or as a command constructor's
//!   argument); prose that merely names the program is not flagged.
//!
//! # What a pattern is
//!
//! A pattern is one sudoers grant: a [`Program`] plus the fixed subcommand
//! words that follow it (`zfs snapshot`, `btrfs subvolume delete`, `chown`).
//! Flags and values are [`HoleKind`]s the caller fills with
//! [`RemoteCmd::push_literal`] (fixed flags) and [`RemoteCmd::arg`] /
//! [`RemoteCmd::operand`] (values). The holes describe the remainder of the
//! command for the reader and for the grant generator; they are not emitted by
//! [`ElevatedPattern::cmd`].
//!
//! The sudoers grant scopes the program, the fixed words and (for a snapshot
//! hole) the operand shape, never the flags: sudo matches its glob against
//! the arguments joined into one string, so `zfs destroy *@*` also admits
//! `zfs destroy -R pool/a@x`. Flags are constrained on this side instead. A
//! pattern declares which flag words it admits ([`FlagWords`]): none without
//! a `Flags` hole, only the listed ones for `flags [...]`, any otherwise
//! ([`ElevatedPattern::allowed_flags`]). [`check_registered`] attributes each
//! `sudo` invocation to the **longest** registered prefix it starts with and
//! refuses a flag word that pattern does not admit, and
//! [`MockSshRunner`](crate::ssh::MockSshRunner) runs that check on every
//! command it records, so a test driving a call site that adds an undeclared
//! flag fails. Where a shorter pattern plus a pushed word renders as a longer
//! one, the shorter pattern is kept private to its module (see
//! `PREFIX_OVERLAP_EXEMPTIONS` in the tests).
//!
//! A pattern with holes has at least one value hole: its rule ends in a glob,
//! and sudo's glob does not match an empty argument list. A command the
//! tooling runs only one exact way (`btrfs filesystem show --raw`) declares
//! all of it as fixed words and no holes; its rule is that exact command line.
//!
//! A compound shell command (`mkdir … && chown …`) is built from one pattern
//! per elevated program, joined with [`RemoteCmd::append`], so each sudoers
//! entry stays one command.
//!
//! A pattern also declares its [`Scope`]: the filesystem backend whose nodes
//! need it (`zfs`, `btrfs`), or any node. [`verify::verify`] probes only the
//! patterns in scope for a node's backend and reports the rest as skipped.
//!
//! # Using the registry
//!
//! - [`grant::render`] turns the registry into a sudoers file or a NixOS
//!   `security.sudo.extraRules` list (`hlctrl privileges`).
//! - [`verify::verify`] asks a node's sudo, without running anything, whether
//!   each pattern is granted (`hlctrl privileges --check`, the
//!   `homelab_privileges` MCP tool).

pub mod grant;
pub mod verify;

pub use grant::{GrantFormat, GrantUser, Platform, render};
pub use verify::{
    GrantCheck, GrantCounts, GrantStatus, NodeGrantReport, privileges_json, verify, verify_nodes,
};

use crate::fs::model::Backend;
use crate::remote_cmd::{Frag, RemoteCmd};

#[doc(hidden)]
pub use linkme as __linkme;

/// The elevation program. Lives here, and only here, so a source scan for the
/// word can tell this module from everything else.
pub(crate) const SUDO: &str = "sudo";

/// Every [`ElevatedPattern`] linked into the running binary.
///
/// Populated at link time by [`elevated!`](crate::elevated): only the crates
/// linked into a binary contribute, so a binary that should know every pattern
/// must link every crate that declares one.
#[linkme::distributed_slice]
pub static ELEVATED_PATTERNS: [ElevatedPattern];

/// A binary run under `sudo`.
///
/// Named rather than spelled so the grant generator can map each one to an
/// absolute path per platform; [`Program::name`] is the bare name the remote
/// shell resolves through sudo's `secure_path`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Program {
    Btrfs,
    Cat,
    Chmod,
    Chown,
    Grep,
    Install,
    Mkdir,
    Mv,
    Rm,
    Rmdir,
    Rsync,
    Stat,
    Tee,
    Test,
    Zfs,
}

impl Program {
    /// The program's bare name, as it appears after `sudo` on the wire.
    pub const fn name(self) -> &'static str {
        match self {
            Program::Btrfs => "btrfs",
            Program::Cat => "cat",
            Program::Chmod => "chmod",
            Program::Chown => "chown",
            Program::Grep => "grep",
            Program::Install => "install",
            Program::Mkdir => "mkdir",
            Program::Mv => "mv",
            Program::Rm => "rm",
            Program::Rmdir => "rmdir",
            Program::Rsync => "rsync",
            Program::Stat => "stat",
            Program::Tee => "tee",
            Program::Test => "test",
            Program::Zfs => "zfs",
        }
    }
}

/// What fills a position after a pattern's fixed words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HoleKind {
    /// Fixed option flags chosen by the code at the call site (`-p`, `-R`,
    /// `-H -o name`). `sudo` cannot constrain these, so a grant admits any.
    /// Never a pattern's only kind of hole: see the module doc.
    Flags,
    /// An absolute path on the node.
    Path,
    /// A ZFS dataset name.
    Dataset,
    /// A ZFS snapshot name (`dataset@name`).
    Snapshot,
    /// A ZFS property assignment or list (`key=value`, `prop,prop`).
    Property,
    /// An `owner[:group]` ownership spec.
    Owner,
    /// An octal file mode.
    Mode,
    /// A fixed-string search needle.
    Needle,
    /// The `rsync --server …` argument vector the local rsync sends.
    RsyncServer,
    /// A ZFS user-hold tag (`zfs release <tag> <snapshot>`).
    Tag,
}

/// Which flag words may fill a pattern's [`HoleKind::Flags`] hole, as
/// [`check_registered`] enforces on every command a
/// [`MockSshRunner`](crate::ssh::MockSshRunner) records. The grant cannot
/// constrain flags; this is what keeps a call site from adding one the
/// pattern was not declared for.
#[derive(Debug, Clone, Copy)]
pub enum FlagWords {
    /// Any flags (the default). A pattern without a `Flags` hole admits none
    /// regardless.
    Any,
    /// Only these exact words, each optional. Declared with
    /// `flags [...]` in [`elevated!`](crate::elevated).
    Only(&'static [Frag]),
}

impl FlagWords {
    /// What [`elevated!`](crate::elevated) declares: [`FlagWords::Any`] for no
    /// `flags [...]` list (the macro admits no empty one), otherwise
    /// [`FlagWords::Only`] those words.
    #[doc(hidden)]
    pub const fn declared(words: &'static [Frag]) -> Self {
        if words.is_empty() {
            FlagWords::Any
        } else {
            FlagWords::Only(words)
        }
    }
}

impl HoleKind {
    /// Short lowercase name, for the generated documentation.
    pub const fn label(self) -> &'static str {
        match self {
            HoleKind::Flags => "flags",
            HoleKind::Path => "path",
            HoleKind::Dataset => "dataset",
            HoleKind::Snapshot => "snapshot",
            HoleKind::Property => "property",
            HoleKind::Owner => "owner",
            HoleKind::Mode => "mode",
            HoleKind::Needle => "needle",
            HoleKind::RsyncServer => "rsync-server-args",
            HoleKind::Tag => "tag",
        }
    }

    /// A value shaped like the real ones, standing in for this hole in a
    /// grant probe ([`verify::probe_cmd`]). `None` for [`HoleKind::Flags`]:
    /// sudo cannot constrain flags, so the probe sends none.
    ///
    /// The shapes are what lets a rule narrower than the generated one still
    /// report granted: a Snapshot placeholder `pool/hlctrl-probe@deploy-probe`
    /// matches `zfs destroy *@deploy-*`, and a Path placeholder is absolute.
    pub const fn probe_value(self) -> Option<&'static str> {
        match self {
            HoleKind::Flags => None,
            HoleKind::Path => Some("/hlctrl-privilege-probe"),
            HoleKind::Dataset => Some("pool/hlctrl-probe"),
            HoleKind::Snapshot => Some("pool/hlctrl-probe@deploy-probe"),
            HoleKind::Property => Some("name"),
            HoleKind::Owner => Some("root:root"),
            HoleKind::Mode => Some("0600"),
            HoleKind::Needle => Some("hlctrl-privilege-probe"),
            HoleKind::RsyncServer => Some("--server"),
            HoleKind::Tag => Some("hlctrl-probe"),
        }
    }

    /// The sudoers glob a generated rule ends with when this is the
    /// pattern's last hole ([`grant::rule_command`]).
    ///
    /// `*` for every kind except [`HoleKind::Snapshot`], whose values always
    /// contain `@`: its `*@*` keeps a bare dataset name (`zfs destroy
    /// pool/app`) outside the rule. The glob still admits any flags, because
    /// sudo matches it against the arguments joined into one string.
    pub const fn grant_glob(self) -> &'static str {
        match self {
            HoleKind::Snapshot => "*@*",
            _ => "*",
        }
    }
}

/// Which nodes need a pattern, by filesystem backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// Every node: the shared coreutils patterns and `rsync`.
    Any,
    /// Nodes whose backend is ZFS ([`Backend::Zfs`]).
    Zfs,
    /// Nodes whose backend is btrfs ([`Backend::Btrfs`]).
    Btrfs,
}

impl Scope {
    /// `any`, `zfs` or `btrfs`.
    pub const fn label(self) -> &'static str {
        match self {
            Scope::Any => "any",
            Scope::Zfs => "zfs",
            Scope::Btrfs => "btrfs",
        }
    }

    /// Does a node with filesystem backend `backend` (`None`: neither ZFS nor
    /// btrfs, per [`backend_for_node`](crate::fs::resolve::backend_for_node))
    /// need a pattern of this scope?
    pub const fn applies_to(self, backend: Option<Backend>) -> bool {
        matches!(
            (self, backend),
            (Scope::Any, _)
                | (Scope::Zfs, Some(Backend::Zfs))
                | (Scope::Btrfs, Some(Backend::Btrfs))
        )
    }
}

/// One declared `sudo` command shape: a program, its fixed subcommand words,
/// and the holes the caller fills.
///
/// Declare with [`elevated!`](crate::elevated), never by hand: the macro is
/// what registers the pattern in [`ELEVATED_PATTERNS`].
#[derive(Debug)]
pub struct ElevatedPattern {
    /// Stable identifier, the declaring `static`'s name.
    pub id: &'static str,
    /// Why the tooling needs this elevated.
    pub purpose: &'static str,
    /// The binary run under `sudo`.
    pub program: Program,
    /// Fixed words emitted after the program by [`cmd`][Self::cmd]
    /// (`["subvolume", "delete"]`). Part of the grant. Each is a [`Frag`],
    /// checked at compile time by the [`elevated!`](crate::elevated) macro.
    pub fixed: &'static [Frag],
    /// What the caller appends after the fixed words, in order.
    pub holes: &'static [HoleKind],
    /// The flag words the `Flags` hole admits.
    pub flags: FlagWords,
    /// Which nodes need this pattern.
    pub scope: Scope,
    /// `module_path!()` of the declaration.
    pub declared_in: &'static str,
}

impl ElevatedPattern {
    /// Start a `sudo` command of this shape: `sudo <program> <fixed…>`.
    ///
    /// The only way to obtain a [`RemoteCmd`] that runs `sudo`. The caller
    /// appends flags with [`RemoteCmd::push_literal`] and values with
    /// [`RemoteCmd::arg`] / [`RemoteCmd::operand`] exactly as before.
    pub fn cmd(&self) -> RemoteCmd {
        let mut parts = Vec::with_capacity(2 + self.fixed.len());
        parts.push(SUDO.to_string());
        parts.push(self.program.name().to_string());
        parts.extend(self.fixed.iter().map(|w| w.as_str().to_string()));
        RemoteCmd::from_elevated_parts(parts)
    }

    /// The words a `sudo` invocation of this pattern starts with, after
    /// `sudo` itself: `<program> <fixed…>`.
    pub fn prefix(&self) -> String {
        std::iter::once(self.program.name())
            .chain(self.fixed.iter().map(|w| w.as_str()))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The flag words a command of this pattern may carry before its `--`,
    /// or `None` when any are admitted.
    ///
    /// - A `Flags` hole declared [`FlagWords::Any`], or an
    ///   [`HoleKind::RsyncServer`] hole (whose value is itself `--server …`):
    ///   unconstrained.
    /// - A `Flags` hole declared [`FlagWords::Only`]: exactly those words.
    /// - No `Flags` hole: none. The snapshot `zfs destroy` pattern cannot
    ///   carry a `-R`, whichever way a call site tries to add one.
    pub fn allowed_flags(&self) -> Option<&'static [Frag]> {
        if self.holes.contains(&HoleKind::RsyncServer) {
            return None;
        }
        if !self.holes.contains(&HoleKind::Flags) {
            return Some(&[]);
        }
        match self.flags {
            FlagWords::Any => None,
            FlagWords::Only(words) => Some(words),
        }
    }

    /// The crate that declared this pattern (first `module_path!` segment).
    pub fn crate_name(&self) -> &'static str {
        self.declared_in
            .split("::")
            .next()
            .unwrap_or(self.declared_in)
    }
}

/// Declare an [`ElevatedPattern`] and register it in [`ELEVATED_PATTERNS`].
///
/// ```ignore
/// hlctrl_core::elevated!(
///     /// Take a deploy snapshot.
///     pub(crate) ZFS_SNAPSHOT,
///     "zfs snapshot of the datasets a deploy touches",
///     Zfs ["snapshot"] [Snapshot],
///     scope Zfs
/// );
/// let cmd = ZFS_SNAPSHOT.cmd().arg("pool/app@deploy-x")?;
/// ```
///
/// The first list is the fixed words emitted after the program, each checked
/// at compile time by [`frag!`](crate::frag); the second is the
/// [`HoleKind`]s the caller fills, in order. An optional `flags [...]` list
/// ([`FlagWords::Only`]) restricts the `Flags` hole to those words; without
/// it the hole admits any. `scope` is the [`Scope`] of nodes that need the
/// pattern.
#[macro_export]
macro_rules! elevated {
    (
        $(#[$meta:meta])*
        $vis:vis $name:ident,
        $purpose:literal,
        $program:ident [$($fixed:literal),* $(,)?] [$($hole:ident),* $(,)?],
        $(flags [$($flag:literal),+ $(,)?],)?
        scope $scope:ident
    ) => {
        $(#[$meta])*
        #[$crate::privileges::__linkme::distributed_slice($crate::privileges::ELEVATED_PATTERNS)]
        #[linkme(crate = $crate::privileges::__linkme)]
        $vis static $name: $crate::privileges::ElevatedPattern =
            $crate::privileges::ElevatedPattern {
                id: stringify!($name),
                purpose: $purpose,
                program: $crate::privileges::Program::$program,
                fixed: &[$($crate::frag!($fixed)),*],
                holes: &[$($crate::privileges::HoleKind::$hole),*],
                flags: $crate::privileges::FlagWords::declared(
                    &[$($($crate::frag!($flag)),+)?],
                ),
                scope: $crate::privileges::Scope::$scope,
                declared_in: module_path!(),
            };
    };
}

// ---------------------------------------------------------------------------
// Shared coreutils patterns
// ---------------------------------------------------------------------------
//
// One pattern per program: flag variants (`mkdir` / `mkdir -p`, `rm -f`,
// `chown -R`) are `Flags` holes of the same grant, because sudo cannot
// constrain flags anyway. Filesystem-specific patterns (zfs, btrfs) live in
// their backends.
//
// Every pattern is declared in this crate. Link-time collection only sees the
// crates linked into a binary, and every binary that reports or verifies
// grants (`hlctrl`, `hlctrl-mcp`, `hlctrl-deploy`) links `hlctrl-core`, so a
// pattern declared here is in all of them. A pattern declared in another
// crate would be missing from any binary that does not link that crate.

crate::elevated!(
    /// Change a path's owner and/or group.
    pub CHOWN,
    "set owner/group on created datasets, subvolumes, directories, files and the deploy lock",
    Chown [] [Flags, Owner, Path],
    scope Any
);

crate::elevated!(
    /// Change a path's mode.
    pub CHMOD,
    "set the mode of created directories and edited files",
    Chmod [] [Flags, Mode, Path],
    scope Any
);

crate::elevated!(
    /// Create a directory (`-p` for a parent chain; plain for the lock mutex).
    pub MKDIR,
    "create btrfs/directory storage parents, the locks dir and the deploy lock",
    Mkdir [] [Flags, Path],
    scope Any
);

crate::elevated!(
    /// Rename a path.
    pub MV,
    "btrfs subvolume swap during restore; atomic rename of the lock's expires file",
    Mv [] [Flags, Path, Path],
    scope Any
);

crate::elevated!(
    /// Remove files.
    pub RM,
    "remove deploy-lock metadata files on release, reclaim and clear",
    Rm [] [Flags, Path],
    scope Any
);

crate::elevated!(
    /// Remove an empty directory.
    pub RMDIR,
    "remove the deploy lock directory on release, reclaim and clear",
    Rmdir [] [Flags, Path],
    scope Any
);

crate::elevated!(
    /// Write stdin to a file, truncating it in place.
    pub TEE,
    "in-place file writes (inode, owner, mode and ACLs kept); the lock's expires file; expire a named NFSv4 client via its ctl file; release nfsd state on a filesystem via unlock_filesystem",
    Tee [] [Flags, Path],
    scope Any
);

crate::elevated!(
    /// Create a file with a given mode from a source.
    pub INSTALL,
    "create a new file private (mode 600) before writing it; write the lock's meta.json",
    Install [] [Flags, Mode, Path, Path],
    scope Any
);

crate::elevated!(
    /// Read a file.
    pub CAT,
    "read the deploy lock's meta.json and expires file",
    Cat [] [Path],
    scope Any
);

crate::elevated!(
    /// Test a path's type.
    pub TEST,
    "probe whether the deploy lock directory / meta.json exists",
    Test [] [Flags, Path],
    scope Any
);

crate::elevated!(
    /// Stat a path.
    pub STAT,
    "read the deploy lock directory's mtime; read mount-namespace ids and cwd/root/exe devices for the dataset-destroy holder scan",
    Stat [] [Flags, Path],
    scope Any
);

crate::elevated!(
    /// Search a file for a fixed string.
    pub GREP,
    "lock watchdog nonce check; read every NFSv4 client's info and states under /proc/fs/nfsd/clients for the dataset-destroy preflight",
    Grep [] [Flags, Needle, Path],
    scope Any
);

crate::elevated!(
    /// The remote end of an rsync push that sets ownership (`--chown`).
    ///
    /// Used by `hlctrl-deploy`'s `ssh_push` as the `--rsync-path` value, so
    /// the remote shell runs it as `sudo rsync --server …`.
    pub RSYNC,
    "receive a pushed tree whose files are chowned to a configured owner/group",
    Rsync [] [RsyncServer],
    scope Any
);

// ---------------------------------------------------------------------------
// Matching recorded commands against the registry
// ---------------------------------------------------------------------------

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
pub(crate) const fn contains_elevation_token(fragment: &str) -> bool {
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
pub(crate) const fn is_elevation_program(value: &str) -> bool {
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
///
/// The one position rule for the elevation program: [`RemoteCmd`]'s
/// construction-time guard and [`check_registered`] both decide with it.
pub(crate) fn at_command_position(preceding: &str) -> bool {
    let last = preceding.trim_end_matches([' ', '\t', '\n']);
    if last.is_empty() || last.ends_with([';', '|', '&', '(', '`', '{']) {
        return true;
    }
    last.rsplit([' ', '\t', '\n'])
        .next()
        .is_some_and(|w| COMMAND_PREFIX_WORDS.contains(&w))
}

/// The byte range of the first word in `text` at or after `from` that runs
/// the elevation program: its basename is the program
/// ([`is_elevation_program`]) and it is in command position
/// ([`at_command_position`] of the text before it). `from` must be at a word
/// boundary.
///
/// Reads `text` as shell words without tracking quotes, so it errs towards
/// finding one: `echo 'a; sudo'` reports the quoted word.
pub(crate) fn elevation_invocation(text: &str, from: usize) -> Option<std::ops::Range<usize>> {
    let bytes = text.as_bytes();
    let mut i = from;
    while i < bytes.len() {
        if !is_word_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_word_byte(bytes[i]) {
            i += 1;
        }
        // `start` indexes an ASCII byte, so it is a char boundary.
        if basename_is_elevation(bytes, start, i) && at_command_position(&text[..start]) {
            return Some(start..i);
        }
    }
    None
}

/// Check that every `sudo` invocation in a rendered command starts with a
/// pattern registered in [`ELEVATED_PATTERNS`].
///
/// An invocation is the elevation program in command position, found by
/// [`elevation_invocation`] — the same position rule [`RemoteCmd`] enforces at
/// construction. The word as an argument (`chown :sudo`, `ls sudo`, a path
/// with a `sudo` component) is data, not an invocation.
///
/// A grant probe ([`verify::probe_cmd`], `sudo -n -l <pattern> …`) is
/// accepted when the command it lists is a registered pattern.
///
/// The invocation is attributed to the **longest** registered prefix it
/// starts with, so `zfs destroy -r …` is `ZFS_DESTROY_RECURSIVE`'s and
/// `zfs destroy …` is `ZFS_DESTROY`'s. Its flag words — every argument
/// before a `--` that starts with `-` — must then be ones that pattern admits
/// ([`ElevatedPattern::allowed_flags`]): none for a pattern without a `Flags`
/// hole, only the declared ones for a [`FlagWords::Only`] hole.
///
/// The arguments are read by [`simple_command_words`], which models quoting
/// and redirections (`2>&1`, `>|file`, `&>file`, `<&-`: neither the operator
/// nor its target is an argument) and a double-quoted `$name` / `$(…)`,
/// which is one word; such a word in flag position counts as a flag word,
/// since it may expand to one. An invocation whose arguments contain an
/// expansion it does not model — an unquoted `$`, `{`, `` ` ``, glob
/// character or line continuation, or a quoted `"$@"`-like one — is refused,
/// whatever its pattern: the shell could turn it into a flag word the text
/// does not show.
///
/// Text cannot tell a pattern from a shorter one with the longer one's extra
/// fixed word pushed on (`ZFS_DESTROY` + `-r` renders as
/// `ZFS_DESTROY_RECURSIVE`); that pairing is closed by visibility instead —
/// see the `registered_prefixes_do_not_overlap` test.
///
/// Returns the offending remainder (what follows `sudo `) on failure.
pub fn check_registered(command: &str) -> std::result::Result<(), String> {
    let mut from = 0;
    while let Some(word) = elevation_invocation(command, from) {
        from = word.end;
        let rest = command[word.end..].trim_start_matches(' ');
        let invoked = rest.strip_prefix(verify::PROBE_FLAGS).unwrap_or(rest);
        let matched = ELEVATED_PATTERNS
            .iter()
            .filter_map(|p| {
                let prefix = p.prefix();
                let tail = invoked.strip_prefix(prefix.as_str())?;
                (tail.is_empty() || tail.starts_with(' ') || tail.starts_with(')')).then_some((
                    p,
                    prefix.len(),
                    tail,
                ))
            })
            .max_by_key(|(_, len, _)| *len);
        let Some((pattern, _, tail)) = matched else {
            return Err(rest.to_string());
        };
        let Some(words) = simple_command_words(tail) else {
            return Err(rest.to_string());
        };
        if let Some(allowed) = pattern.allowed_flags() {
            let stray = words
                .into_iter()
                .take_while(|w| w != "--")
                // A word starting with a quoted expansion may expand to a flag.
                .any(|w| w.starts_with(['-', '$']) && !allowed.iter().any(|f| f.as_str() == w));
            if stray {
                return Err(rest.to_string());
            }
        }
    }
    Ok(())
}

/// The arguments of the simple command at the start of `text`, quotes
/// removed: words split on unquoted blanks, ending at an unquoted `;`, `|`,
/// `&`, `&&`, `||`, `)` or newline. Understands `'…'`, `"…"` (with `\`
/// escapes) and a bare `\`, which is what [`RemoteCmd`]'s quoting emits.
///
/// Redirections are not arguments: an unquoted `<` or `>` (with an optional
/// all-digit fd word glued before it) opens one — `>`, `>>`, `>|`, `>&`,
/// `<`, `<<`, `<<-`, `<<<`, `<&`, `<>`, and bash's `&>` / `&>>` — and the
/// next word is its target (`2>&1`, `> /dev/null`, `<&-`); both are dropped.
///
/// A double-quoted `$name`, `${name}` or `$(…)` expands to exactly one word,
/// so it is kept as written (`"$(id -un)"` is the word `$(id -un)`); the
/// caller treats a word starting with `$` as one that may expand to a flag.
///
/// `None` when the command uses an expansion this does not model, so a
/// caller fails closed rather than trusting words the shell would change:
/// an unquoted `$`, `` ` ``, `{` (bash brace expansion), `*`, `?` or `[`
/// (globs); inside double quotes a `` ` ``, `$@` or another special
/// parameter, a `${…}` that is more than a name, or a `$(…)` that nests
/// quotes or expansions; or a `\`-newline line continuation.
fn simple_command_words(text: &str) -> Option<Vec<String>> {
    /// End the word being read: keep it, or drop it as a redirection target.
    fn end_word(word: &mut Option<String>, words: &mut Vec<String>, target: &mut bool) {
        if let Some(w) = word.take() {
            if std::mem::take(target) {
                return;
            }
            words.push(w);
        }
    }

    let mut words = Vec::new();
    let mut word: Option<String> = None;
    // A redirection operator was read; the next word is its target.
    let mut target = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => end_word(&mut word, &mut words, &mut target),
            ';' | '|' | ')' | '\n' => break,
            // bash `&>file` / `&>>file`; anything else is `&` or `&&`.
            '&' if chars.peek() == Some(&'>') => {
                chars.next();
                end_word(&mut word, &mut words, &mut target);
                chars.next_if_eq(&'>');
                target = true;
            }
            '&' => break,
            '<' | '>' => {
                // An all-digit word glued to the operator is its fd number.
                if word
                    .as_deref()
                    .is_some_and(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit()))
                {
                    word = None;
                }
                end_word(&mut word, &mut words, &mut target);
                let second = match c {
                    '>' => chars.next_if(|n| matches!(n, '>' | '&' | '|')),
                    _ => chars.next_if(|n| matches!(n, '<' | '&' | '>')),
                };
                if second == Some('<') {
                    chars.next_if(|n| matches!(n, '-' | '<'));
                }
                target = true;
            }
            '$' | '`' | '{' | '*' | '?' | '[' => return None,
            '\'' => {
                let w = word.get_or_insert_with(String::new);
                w.extend(chars.by_ref().take_while(|c| *c != '\''));
            }
            '"' => {
                let w = word.get_or_insert_with(String::new);
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        // A quoted expansion is one word, kept as written.
                        '$' => {
                            w.push('$');
                            match chars.next_if(|n| matches!(n, '(' | '{')) {
                                // `${name}` only: `${@}` is several words,
                                // `${x:-…}` a nested word.
                                Some('{') => {
                                    w.push('{');
                                    loop {
                                        match chars.next()? {
                                            '}' => break,
                                            n if n.is_ascii_alphanumeric() || n == '_' => w.push(n),
                                            _ => return None,
                                        }
                                    }
                                    w.push('}');
                                }
                                // `$(…)` / `$((…))`, refused if it nests
                                // quoting or another expansion.
                                Some(open) => {
                                    w.push(open);
                                    let mut depth = 1;
                                    while depth > 0 {
                                        let n = chars.next()?;
                                        if matches!(n, '"' | '\'' | '`' | '\\' | '$') {
                                            return None;
                                        }
                                        depth += usize::from(n == '(');
                                        depth -= usize::from(n == ')');
                                        w.push(n);
                                    }
                                }
                                // `$name`; `"$@"` and `"$*"` are several
                                // words, the other specials are not needed.
                                None => {
                                    if !chars
                                        .peek()
                                        .is_some_and(|n| n.is_ascii_alphabetic() || *n == '_')
                                    {
                                        return None;
                                    }
                                    while let Some(n) =
                                        chars.next_if(|n| n.is_ascii_alphanumeric() || *n == '_')
                                    {
                                        w.push(n);
                                    }
                                }
                            }
                        }
                        '`' => return None,
                        '\\' => match chars.next() {
                            Some('\n') => return None,
                            next => w.extend(next),
                        },
                        c => w.push(c),
                    }
                }
            }
            '\\' => match chars.next() {
                Some('\n') => return None,
                next => word.get_or_insert_with(String::new).extend(next),
            },
            c => word.get_or_insert_with(String::new).push(c),
        }
    }
    end_word(&mut word, &mut words, &mut target);
    Some(words)
}

/// Panic unless every `sudo` invocation in `command` matches a registered
/// pattern. Called by [`MockSshRunner`](crate::ssh::MockSshRunner) on every
/// recorded command, so any test that drives a code path also checks that
/// path's elevation is declared.
#[track_caller]
pub fn assert_registered(command: &str) {
    if let Err(rest) = check_registered(command) {
        panic!(
            "unregistered sudo invocation `sudo {rest}` in command {command:?}: \
             declare it with hlctrl_core::elevated! and build it with ElevatedPattern::cmd()"
        );
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::path::{Path, PathBuf};

    use super::*;

    #[test]
    fn ids_are_unique_and_named() {
        let mut seen = HashSet::new();
        for p in ELEVATED_PATTERNS.iter() {
            assert!(seen.insert(p.id), "duplicate elevated pattern id {}", p.id);
            assert!(
                p.id.chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'),
                "pattern id {} must be SCREAMING_SNAKE_CASE",
                p.id
            );
            assert!(!p.purpose.is_empty(), "pattern {} has no purpose", p.id);
            // The purpose is written unescaped into a sudoers / Nix `#` comment
            // and a Markdown table cell: a line break would emit a live rule
            // line, a `|` would split the table row.
            assert!(
                !p.purpose.contains(['\n', '\r', '|']),
                "pattern {} purpose must be one line with no `|`: {:?}",
                p.id,
                p.purpose
            );
        }
    }

    #[test]
    fn grants_are_unique() {
        // Two ids for one grant is the creep this registry exists to stop.
        let mut seen = HashSet::new();
        for p in ELEVATED_PATTERNS.iter() {
            assert!(
                seen.insert(p.prefix()),
                "pattern {} duplicates the grant `{}` of another pattern",
                p.id,
                p.prefix()
            );
        }
    }

    /// Pairs `(shorter, longer, why)` where `shorter`'s prefix is a
    /// word-prefix of `longer`'s. [`check_registered`] attributes a command to
    /// the longest prefix, so it can refuse a flag `shorter` was not declared
    /// with — but `shorter` plus `longer`'s extra fixed word renders exactly
    /// as `longer`, and no text check can tell them apart. Each pair needs a
    /// structural reason that mis-build cannot be written.
    const PREFIX_OVERLAP_EXEMPTIONS: &[(&str, &str, &str)] = &[(
        "ZFS_DESTROY",
        "ZFS_DESTROY_RECURSIVE",
        "ZFS_DESTROY is private to crate::fs::zfs (its one use is the retention reaper), so no \
         other module can push `-r` onto it; and it has no Flags hole, so check_registered \
         refuses `-R`, `-r` after another word, or any other flag pushed onto it. Its grant \
         `zfs destroy *@*` does not help: it scopes the verb and the operand shape, not flags, \
         and admits `zfs destroy -R pool/a@x` (which destroys dependent clones)",
    )];

    fn registered(id: &str) -> &'static ElevatedPattern {
        ELEVATED_PATTERNS
            .iter()
            .find(|p| p.id == id)
            .unwrap_or_else(|| panic!("no pattern {id}"))
    }

    #[test]
    fn registered_prefixes_do_not_overlap() {
        let mut overlaps = Vec::new();
        for short in ELEVATED_PATTERNS.iter() {
            for long in ELEVATED_PATTERNS.iter() {
                let (ps, pl) = (short.prefix(), long.prefix());
                if pl
                    .strip_prefix(ps.as_str())
                    .is_some_and(|t| t.starts_with(' '))
                {
                    overlaps.push((short.id, long.id));
                    // The shorter pattern must refuse every flag word, so the
                    // only mis-build left is the exact longer prefix.
                    assert_eq!(
                        short.allowed_flags().map(<[Frag]>::len),
                        Some(0),
                        "{} overlaps {} and admits flags",
                        short.id,
                        long.id
                    );
                }
            }
        }
        overlaps.sort_unstable();
        let mut exempt: Vec<(&str, &str)> = PREFIX_OVERLAP_EXEMPTIONS
            .iter()
            .map(|(s, l, why)| {
                assert!(!why.is_empty());
                (*s, *l)
            })
            .collect();
        exempt.sort_unstable();
        assert_eq!(
            overlaps, exempt,
            "a pattern's grant is a word-prefix of another's: make the shorter one unable to \
             emit the longer one's words, then justify it in PREFIX_OVERLAP_EXEMPTIONS"
        );
    }

    #[test]
    fn declared_flag_lists_belong_to_a_flags_hole() {
        for p in ELEVATED_PATTERNS.iter() {
            if let FlagWords::Only(words) = p.flags {
                assert!(p.holes.contains(&HoleKind::Flags), "{}", p.id);
                for w in words {
                    let w = w.as_str();
                    assert!(
                        w.starts_with('-') && w != "--" && !w.contains(' '),
                        "{}: {w:?}",
                        p.id
                    );
                }
            }
        }
        assert!(matches!(
            registered("ZFS_DESTROY_RECURSIVE").allowed_flags(),
            Some([nv]) if nv.as_str() == "-nv"
        ));
        assert_eq!(
            registered("ZFS_DESTROY").allowed_flags().map(<[Frag]>::len),
            Some(0)
        );
        assert!(registered("CHOWN").allowed_flags().is_none());
        assert!(registered("RSYNC").allowed_flags().is_none());
    }

    /// The mis-builds a flag hole used to admit: a recursive flag on the
    /// snapshot-only pattern, a wider one on the recursive pattern.
    #[test]
    fn check_registered_refuses_undeclared_flags() {
        use crate::frag;
        let snap = registered("ZFS_DESTROY");
        let rec = registered("ZFS_DESTROY_RECURSIVE");
        let refused = [
            snap.cmd().push_literal(frag!("-R")).arg("pool/a").unwrap(),
            snap.cmd()
                .push_literal(frag!("-f"))
                .arg("pool/a@x")
                .unwrap(),
            snap.cmd().push_literal(frag!("-rR")).arg("pool/a").unwrap(),
            // A runtime value in flag position, quoted or not.
            snap.cmd().arg("-R").unwrap().arg("pool/a").unwrap(),
            snap.cmd().arg("-f").unwrap().arg("pool/a@x").unwrap(),
            rec.cmd().push_literal(frag!("-R")).arg("pool/a").unwrap(),
            rec.cmd()
                .push_literal(frag!("-R --"))
                .operand("pool/a")
                .unwrap(),
            rec.cmd().push_literal(frag!("-nvR")).arg("pool/a").unwrap(),
            rec.cmd()
                .push_literal(frag!("-nv -f --"))
                .operand("pool/a")
                .unwrap(),
        ];
        for cmd in refused {
            let rendered = cmd.build();
            assert!(check_registered(&rendered).is_err(), "{rendered}");
        }
        for raw in [
            "sudo zfs destroy '-R' pool/a",
            "sudo zfs destroy \"-r\" pool/a@x",
            "sudo zfs destroy pool/a@x -R",
            "true && sudo zfs destroy -r -R pool/a; true",
        ] {
            assert!(check_registered(raw).is_err(), "{raw}");
        }

        let accepted = [
            snap.cmd().arg("pool/a@x").unwrap(),
            rec.cmd()
                .push_literal(frag!("--"))
                .operand("pool/a")
                .unwrap(),
            rec.cmd()
                .push_literal(frag!("-nv --"))
                .operand("pool/a")
                .unwrap(),
        ];
        for cmd in accepted {
            let rendered = cmd.build();
            assert_eq!(check_registered(&rendered), Ok(()), "{rendered}");
        }
        for raw in [
            // Flag words of a later command are that command's.
            "sudo zfs destroy pool/a@x && rm -f /x",
            "sudo zfs destroy pool/a@x 2>/dev/null || echo -n x",
            // After `--`, a leading `-` is an operand.
            "sudo zfs unmount -- pool/a",
            "sudo -n -l zfs destroy -r pool/hlctrl-probe",
            "sudo -n -l zfs destroy pool/hlctrl-probe@deploy-probe",
        ] {
            assert_eq!(check_registered(raw), Ok(()), "{raw}");
        }

        // A redirection's `&` or `|` does not hide a flag after it, and an
        // expansion that could produce one is refused.
        let refused = [
            snap.cmd()
                .push_literal(frag!("2>&1 -R"))
                .arg("pool/a@x")
                .unwrap(),
            snap.cmd()
                .push_literal(frag!(">|/dev/null -f"))
                .arg("pool/a@x")
                .unwrap(),
            snap.cmd()
                .push_literal(frag!("&>/dev/null -R"))
                .arg("pool/a@x")
                .unwrap(),
            snap.cmd()
                .push_literal(frag!("<&- -R"))
                .arg("pool/a@x")
                .unwrap(),
            rec.cmd()
                .push_literal(frag!("-nv 2>&1 -f --"))
                .operand("pool/a")
                .unwrap(),
            snap.cmd()
                .push_literal(frag!("$(printf -- -R)"))
                .arg("pool/a@x")
                .unwrap(),
            // A quoted expansion in flag position may be a flag.
            snap.cmd()
                .push_literal(frag!("\"$F\""))
                .arg("pool/a@x")
                .unwrap(),
            rec.cmd()
                .push_literal(frag!("\"$(printf -- -R)\" --"))
                .operand("pool/a")
                .unwrap(),
            snap.cmd()
                .push_literal(frag!("-{R,}"))
                .arg("pool/a@x")
                .unwrap(),
            snap.cmd()
                .push_literal(frag!("\\\n-R"))
                .arg("pool/a@x")
                .unwrap(),
            // Not a flag-hole pattern: the expansion is refused regardless.
            registered("CHOWN")
                .cmd()
                .push_literal(frag!("$X"))
                .arg("root:root")
                .unwrap(),
        ];
        for cmd in refused {
            let rendered = cmd.build();
            assert!(check_registered(&rendered).is_err(), "{rendered}");
        }
        for raw in [
            "sudo zfs destroy pool/a@x `echo -R`",
            "x=`sudo zfs destroy pool/a@x`",
            "sudo zfs destroy pool/a@*",
        ] {
            assert!(check_registered(raw).is_err(), "{raw}");
        }
        for raw in [
            "sudo zfs destroy pool/a@x 2>&1",
            "sudo zfs destroy pool/a@x 2>&-",
            "sudo zfs destroy pool/a@x >&2",
            "sudo zfs destroy pool/a@x > /dev/null 2>&1 </dev/null",
            "sudo zfs destroy pool/a@x &>/dev/null",
            "sudo zfs destroy -r -nv -- pool/a 2>&1 | head -1",
            "printf '%s\\n' 1 | sudo tee '/x/expires.tmp' >/dev/null && sudo mv -f '/a' '/b'",
            "sudo grep -qF '$nonce' '/x/meta.json' 2>/dev/null; then true; fi",
            "( D=$(sudo cat '/x' 2>/dev/null || echo 0); [ \"$D\" -le 0 ] )",
            // A quoted expansion where any flag is admitted, or after `--`.
            "sudo chown \"$(id -un):$(id -gn)\" '/x'",
            "sudo zfs destroy -r -- \"$D\"",
        ] {
            assert_eq!(check_registered(raw), Ok(()), "{raw}");
        }
        // Every grant probe, batched the way a node runs them.
        let all: Vec<&'static ElevatedPattern> = ELEVATED_PATTERNS.iter().collect();
        let batch = verify::batch_probe_cmd(&all).unwrap().build();
        assert_eq!(check_registered(&batch), Ok(()), "{batch}");

        // The one mis-build text cannot catch, which is why ZFS_DESTROY is
        // private (PREFIX_OVERLAP_EXEMPTIONS).
        assert_eq!(
            snap.cmd()
                .push_literal(frag!("-r"))
                .arg("pool/a")
                .unwrap()
                .build(),
            rec.cmd().arg("pool/a").unwrap().build()
        );
    }

    #[test]
    fn simple_command_words_unquote_and_stop_at_operators() {
        let words = |text: &str| simple_command_words(text).expect(text);
        assert_eq!(
            words(" -nv 'a b' \"c\\\"d\" e\\ f -- g; -R"),
            ["-nv", "a b", "c\"d", "e f", "--", "g"]
        );
        for text in ["x) -R", "x | -R", "x || -R", "x & -R", "x && -R", "x\n-R"] {
            assert_eq!(words(text), ["x"], "{text:?}");
        }
        assert_eq!(words("'' x"), ["", "x"]);
        assert!(words("").is_empty());
        // Quoted expansion characters are data.
        assert_eq!(
            words("'$x' '{a,b}' '*' \"{?}\""),
            ["$x", "{a,b}", "*", "{?}"]
        );
    }

    /// A redirection's operator and target are not arguments, and its `&` or
    /// `|` does not end the command: the words after it are still checked.
    #[test]
    fn simple_command_words_skip_redirections() {
        let words = |text: &str| simple_command_words(text).expect(text);
        for text in [
            "x 2>&1 -R",
            "x >&2 -R",
            "x 2>&- -R",
            "x <&0 -R",
            "x <&- -R",
            "x &>/dev/null -R",
            "x &>> /tmp/log -R",
            "x >|/dev/null -R",
            "x 2>|/dev/null -R",
            "x > /dev/null -R",
            "x >>/tmp/log -R",
            "x </dev/null -R",
            "x <>/dev/null -R",
            "x <<<word -R",
            "x 2>/dev/null -R",
            "x 10>/dev/null -R",
            "x '2'>/dev/null -R",
        ] {
            assert_eq!(words(text), ["x", "-R"], "{text:?}");
        }
        // Only an all-digit word is an fd number; anything else is an
        // argument cut short by the operator.
        assert_eq!(words("x2>/dev/null y"), ["x2", "y"]);
        assert_eq!(words("x <<-EOF"), ["x"]);
        assert_eq!(words("x 2>&1)"), ["x"]);
        assert_eq!(words("x 2>&1; -R"), ["x"]);
    }

    /// An expansion the splitter does not model is refused outright.
    #[test]
    fn simple_command_words_refuse_unmodelled_expansions() {
        for text in [
            "x $(printf -- -R)",
            "x $FLAG",
            "x ${FLAG}",
            "x \"`echo -R`\"",
            "x `echo -R`",
            "x \"$@\"",
            "x \"$*\"",
            "x \"${@}\"",
            "x \"${F:--R}\"",
            "x \"$(echo \"-R\")\"",
            "x \"$(echo $F)\"",
            "x \"$(echo -R\"",
            "x -{R,}",
            "x pool/a@*",
            "x pool/a@?",
            "x pool/a@[x]",
            "x \\\n-R",
            "x -\\\nR",
            "x \"a\\\n\"",
        ] {
            assert_eq!(simple_command_words(text), None, "{text:?}");
        }
        // After the command ends, the shell text is not this command's.
        assert_eq!(simple_command_words("x; $y"), Some(vec!["x".to_string()]));
        // A double-quoted expansion is one word, kept as written.
        assert_eq!(
            simple_command_words("x \"$(id -un):$(id -gn)\" \"${F}\" \"$F\" \"a$((1 + 2))\""),
            Some(
                ["x", "$(id -un):$(id -gn)", "${F}", "$F", "a$((1 + 2))"]
                    .map(String::from)
                    .to_vec()
            )
        );
    }

    #[test]
    fn every_value_hole_has_a_probe_value() {
        for p in ELEVATED_PATTERNS.iter() {
            for h in p.holes {
                assert_eq!(
                    h.probe_value().is_none(),
                    *h == HoleKind::Flags,
                    "{}: hole {h:?}",
                    p.id
                );
            }
        }
        // A Snapshot placeholder matches the generated glob and a rule scoped
        // to deploy snapshots.
        let snap = HoleKind::Snapshot.probe_value().expect("value");
        assert!(
            snap.contains('@')
                && snap
                    .split('@')
                    .nth(1)
                    .is_some_and(|n| n.starts_with("deploy-"))
        );
        assert!(
            HoleKind::Path
                .probe_value()
                .is_some_and(|p| p.starts_with('/'))
        );
    }

    /// A ZFS or btrfs program belongs to that backend's nodes; everything else
    /// is needed on any node.
    #[test]
    fn scope_follows_the_program() {
        for p in ELEVATED_PATTERNS.iter() {
            let expected = match p.program {
                Program::Zfs => Scope::Zfs,
                Program::Btrfs => Scope::Btrfs,
                _ => Scope::Any,
            };
            assert_eq!(p.scope, expected, "{}", p.id);
        }
    }

    #[test]
    fn scope_applies_to_matching_backends_only() {
        assert!(Scope::Any.applies_to(None));
        assert!(Scope::Any.applies_to(Some(Backend::Zfs)));
        assert!(Scope::Zfs.applies_to(Some(Backend::Zfs)));
        assert!(!Scope::Zfs.applies_to(Some(Backend::Btrfs)));
        assert!(!Scope::Zfs.applies_to(None));
        assert!(Scope::Btrfs.applies_to(Some(Backend::Btrfs)));
        assert!(!Scope::Btrfs.applies_to(Some(Backend::Zfs)));
    }

    #[test]
    fn every_pattern_renders_sudo_program_fixed() {
        for p in ELEVATED_PATTERNS.iter() {
            let rendered = p.cmd().build();
            assert_eq!(rendered, format!("sudo {}", p.prefix()), "{}", p.id);
            for w in p.fixed {
                let w = w.as_str();
                assert!(
                    !w.is_empty() && !w.contains(' '),
                    "{}: fixed word {w:?} must be one word",
                    p.id
                );
            }
            check_registered(&rendered).expect("a pattern matches itself");
        }
    }

    /// Adding, removing or renaming a `sudo` command shape is a change to
    /// what every node's sudoers must grant. Pinning the id list makes that a
    /// visible diff in review rather than a side effect of a code change.
    ///
    /// Every pattern is declared in this crate, so this test binary sees the
    /// whole registry; `hlctrl-deploy`'s `only_core_declares_patterns` keeps
    /// it that way.
    #[test]
    fn elevated_pattern_ids_are_pinned() {
        let mut ids: Vec<&str> = ELEVATED_PATTERNS.iter().map(|p| p.id).collect();
        ids.sort_unstable();
        assert_eq!(
            ids,
            [
                "BTRFS_FILESYSTEM_SHOW",
                "BTRFS_SUBVOLUME_CREATE",
                "BTRFS_SUBVOLUME_DELETE",
                "BTRFS_SUBVOLUME_LIST",
                "BTRFS_SUBVOLUME_SHOW",
                "BTRFS_SUBVOLUME_SNAPSHOT",
                "CAT",
                "CHMOD",
                "CHOWN",
                "GREP",
                "INSTALL",
                "MKDIR",
                "MV",
                "RM",
                "RMDIR",
                "RSYNC",
                "STAT",
                "TEE",
                "TEST",
                "ZFS_CREATE",
                "ZFS_DESTROY",
                "ZFS_DESTROY_RECURSIVE",
                "ZFS_GET",
                "ZFS_LIST",
                "ZFS_RELEASE",
                "ZFS_ROLLBACK",
                "ZFS_SNAPSHOT",
                "ZFS_UNMOUNT",
                "ZFS_UNSHARE",
            ],
            "the set of sudo command shapes changed: update this list, the generated block in \
             docs/filesystem-privileges.md, and the nodes' sudoers grants together"
        );
        assert!(
            ELEVATED_PATTERNS
                .iter()
                .all(|p| p.crate_name() == "hlctrl_core"),
            "core's test binary links no other declaring crate"
        );
    }

    #[test]
    fn check_registered_accepts_grant_probes_of_registered_patterns() {
        assert!(check_registered("sudo -n -l zfs snapshot hlctrl-privilege-probe").is_ok());
        assert!(check_registered("sudo -n -l chown hlctrl-privilege-probe").is_ok());
        assert!(check_registered("sudo -n -l btrfs filesystem show --raw").is_ok());
        assert_eq!(
            check_registered("sudo -n -l sh -c id"),
            Err("-n -l sh -c id".to_string())
        );
    }

    #[test]
    fn check_registered_accepts_declared_and_rejects_undeclared() {
        assert!(check_registered("sudo zfs snapshot pool/a@x").is_ok());
        assert!(check_registered("printf x | sudo tee /a >/dev/null && sudo mv -f /a /b").is_ok());
        assert!(check_registered("( E=$( sudo cat /x 2>/dev/null) )").is_ok());
        assert!(check_registered("ls /etc/sudoers.d").is_ok());
        assert!(check_registered("cat '/data/my-sudo'").is_ok());
        assert_eq!(
            check_registered("sudo sh -c 'cat > \"$1\"' sh /x"),
            Err("sh -c 'cat > \"$1\"' sh /x".to_string())
        );
        assert!(check_registered("true && sudo zfs send pool/a").is_err());
        // A pattern prefix must end at a word boundary.
        assert!(check_registered("sudo catx /x").is_err());
        // By path, too.
        assert!(check_registered("/usr/bin/sudo sh -c id").is_err());
        assert!(check_registered("true; /usr/bin/sudo zfs snapshot p@x").is_ok());
    }

    /// The word as an argument is data, not an invocation: the same position
    /// rule `RemoteCmd` applies at construction, so a legitimate command the
    /// builder accepts is never rejected here.
    #[test]
    fn check_registered_ignores_the_word_in_argument_position() {
        for command in [
            "chown :sudo -- /x",
            "sudo chown :sudo -- /x",
            "sudo chown sudo:sudo -- /x",
            "ls sudo",
            "ls /usr/bin/sudo",
            "cat '/srv/my sudo/notes'",
            "mkdir -p -- /srv/sudo/x",
            "docker run --name=sudo img",
            "grep -F -- sudo /etc/group",
        ] {
            assert_eq!(check_registered(command), Ok(()), "{command}");
            // MockSshRunner's assertion agrees.
            assert_registered(command);
        }
        // Each of those built through RemoteCmd is accepted there too.
        let built = [
            RemoteCmd::new("chown")
                .unwrap()
                .arg(":sudo")
                .unwrap()
                .push_literal(crate::frag!("--"))
                .operand("/x")
                .unwrap(),
            RemoteCmd::new("ls").unwrap().arg("sudo").unwrap(),
            RemoteCmd::new("cat")
                .unwrap()
                .operand("/srv/my sudo/notes")
                .unwrap(),
        ];
        for cmd in built {
            assert_eq!(check_registered(&cmd.build()), Ok(()));
        }
    }

    #[test]
    fn command_position_follows_operators_and_command_words() {
        for preceding in [
            "", "  ", "true &&", "true;", "a |", "x=$(", "( ", "if", "env",
        ] {
            assert!(at_command_position(preceding), "{preceding:?}");
        }
        for preceding in ["chown :", "ls", "ls -l", "--name=", "cat '/srv/my "] {
            assert!(!at_command_position(preceding), "{preceding:?}");
        }
    }

    #[test]
    fn elevation_program_is_a_whole_word_basename() {
        assert!(is_elevation_program("sudo"));
        assert!(is_elevation_program("/usr/bin/sudo"));
        assert!(!is_elevation_program("sudo zfs"));
        assert!(!is_elevation_program("/srv/sudo/notes"));
        assert!(!is_elevation_program("pseudo"));
        assert!(!is_elevation_program("sudoers"));
        assert!(!is_elevation_program(""));
    }

    /// `contains_elevation_token` is what `frag!` evaluates at compile time;
    /// the same function must give the same answer at run time.
    #[test]
    fn frag_new_refuses_an_elevation_word() {
        use crate::remote_cmd::Frag;
        assert!(Frag::new("&& chown").is_some());
        assert!(Frag::new("&& sudo chown").is_none());
        assert!(Frag::new("--rsync-path=/usr/bin/sudo rsync").is_none());
        assert!(Frag::new("/etc/sudoers.d").is_some());
    }

    #[test]
    fn elevation_token_detection() {
        assert!(contains_elevation_token("sudo"));
        assert!(contains_elevation_token("&& sudo chown"));
        assert!(contains_elevation_token("( DEADLINE=$(sudo cat"));
        assert!(contains_elevation_token("--rsync-path=sudo rsync"));
        assert!(contains_elevation_token("/usr/bin/sudo zfs"));
        assert!(!contains_elevation_token("/etc/sudoers.d"));
        assert!(!contains_elevation_token("maybe_sudo"));
        assert!(!contains_elevation_token("pseudo"));
    }

    // -----------------------------------------------------------------------
    // Source-scan backstop
    // -----------------------------------------------------------------------

    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// Calls whose string argument is command text: a literal passed straight
    /// to one is checked for the word anywhere, not only in command position.
    const COMMAND_CONSTRUCTORS: &[&str] = &[
        "RemoteCmd::new(",
        "RemoteCmd::literal(",
        "push_literal(",
        "frag!(",
        "arg_glued(",
        "operator_script(",
        "Command::new(",
    ];

    /// Would string literal `text`, appearing after the code `context`, put
    /// `sudo` into a command?
    ///
    /// - `sudo` in command position anywhere in the text — the rule
    ///   [`check_registered`] applies to a rendered command, so `"sudo zfs
    ///   …"`, `"x && sudo {}"` and a bare `"sudo"` constant all count;
    /// - the word in an rsync `--rsync-path` value, which rsync hands to a
    ///   remote shell;
    /// - the word as the direct argument of a command constructor
    ///   ([`COMMAND_CONSTRUCTORS`]).
    ///
    /// Prose that merely names the program (`"needs sudo"`) is none of these.
    fn literal_runs_sudo(text: &str, context: &str) -> bool {
        if elevation_invocation(text, 0).is_some() {
            return true;
        }
        if !contains_elevation_token(text) {
            return false;
        }
        let context = context.trim_end().trim_end_matches('&').trim_end();
        text.contains("--rsync-path") || COMMAND_CONSTRUCTORS.iter().any(|c| context.ends_with(c))
    }

    /// A Rust string literal's value, from its source text between the
    /// quotes. Escapes that matter to word splitting become what they denote;
    /// any other escape becomes a space.
    fn unescape(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        let mut chars = raw.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '\\' {
                out.push(c);
                continue;
            }
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('\'') => out.push('\''),
                // A line continuation: the newline and the next line's
                // leading whitespace are not part of the value.
                Some('\n') => {
                    while chars.peek().is_some_and(|c| c.is_whitespace()) {
                        chars.next();
                    }
                }
                _ => out.push(' '),
            }
        }
        out
    }

    /// What [`scan_source`] found in one file.
    #[derive(Debug, Default, PartialEq)]
    struct Scan {
        /// Production string literals that would run `sudo`
        /// ([`literal_runs_sudo`]): 1-based line and value.
        offenders: Vec<(usize, String)>,
        /// Modules declared `#[cfg(test)] mod name;`, whose files are test
        /// code.
        test_modules: Vec<String>,
        /// String literals checked: those outside every test-only item.
        production_literals: usize,
    }

    /// Where a `#[cfg(test)]` attribute's item stands.
    #[derive(Clone, Copy)]
    enum TestItem {
        /// Production code.
        None,
        /// After the attribute, before its item's body: the brace and
        /// bracket depth the attribute appeared at, and where in the code
        /// text it began.
        Pending {
            braces: usize,
            brackets: usize,
            start: usize,
        },
        /// Inside the item's body, opened at this brace depth.
        Body { braces: usize },
    }

    /// Scan one Rust source file for production string literals that would
    /// run `sudo`.
    ///
    /// A small lexer: comments are skipped; string, raw-string, byte-string
    /// and char literals are recognised, so a brace or quote inside one moves
    /// nothing; braces and brackets are counted in code only. An item marked
    /// `#[cfg(test)]` — a `mod tests { … }` anywhere in the file, an `impl`,
    /// a `fn`, a `use` — is skipped to the end of its body (or its `;`, or
    /// its `,` for a field), so production code after a test module is still
    /// scanned. Every other literal is checked with [`literal_runs_sudo`].
    fn scan_source(src: &str) -> Scan {
        const CFG_TEST: &str = "#[cfg(test)]";
        let b = src.as_bytes();
        let mut scan = Scan::default();
        let mut code = String::new();
        let (mut i, mut line) = (0, 1);
        let (mut braces, mut brackets) = (0usize, 0usize);
        let mut test = TestItem::None;
        let is_ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';

        while i < b.len() {
            let rest = &src[i..];
            // Comments.
            if rest.starts_with("//") {
                i += rest.find('\n').unwrap_or(rest.len());
                continue;
            }
            if rest.starts_with("/*") {
                let mut depth = 0;
                while i < b.len() {
                    if b[i..].starts_with(b"/*") {
                        depth += 1;
                        i += 2;
                    } else if b[i..].starts_with(b"*/") {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        line += usize::from(b[i] == b'\n');
                        i += 1;
                    }
                }
                continue;
            }

            // String literals: "…", b"…", r"…", r#"…"#, br"…".
            let after_ident = i > 0 && is_ident(b[i - 1]);
            let prefix = if after_ident {
                0
            } else if rest.starts_with("br") {
                2
            } else if rest.starts_with('r') || rest.starts_with('b') {
                1
            } else {
                0
            };
            let raw = prefix > 0 && rest[..prefix].ends_with('r');
            let hashes = if raw {
                rest[prefix..].bytes().take_while(|c| *c == b'#').count()
            } else {
                0
            };
            if rest[prefix + hashes..].starts_with('"')
                && (prefix > 0 || !after_ident)
                && (raw || hashes == 0)
            {
                let start_line = line;
                let open = i + prefix + hashes + 1;
                let mut j = open;
                let close = loop {
                    if j >= b.len() {
                        break b.len();
                    }
                    match b[j] {
                        b'\\' if !raw => {
                            line += usize::from(b.get(j + 1) == Some(&b'\n'));
                            j += 2;
                        }
                        b'"' if src[j + 1..]
                            .bytes()
                            .take(hashes)
                            .filter(|c| *c == b'#')
                            .count()
                            == hashes =>
                        {
                            break j;
                        }
                        c => {
                            line += usize::from(c == b'\n');
                            j += 1;
                        }
                    }
                };
                let body = &src[open..close.min(b.len())];
                let value = if raw {
                    body.to_string()
                } else {
                    unescape(body)
                };
                if matches!(test, TestItem::None) {
                    scan.production_literals += 1;
                    if literal_runs_sudo(&value, &code) {
                        scan.offenders.push((start_line, value));
                    }
                }
                // The literal stands in the code text as an empty one, so a
                // later literal's context does not run on into this one's.
                code.push_str("\"\"");
                i = (close + 1 + hashes).min(b.len());
                continue;
            }

            // Char literal or lifetime.
            if b[i] == b'\'' {
                let len = if b.get(i + 1) == Some(&b'\\') {
                    rest.get(3..).and_then(|r| r.find('\'')).map(|k| k + 4)
                } else {
                    rest[1..]
                        .chars()
                        .next()
                        .map(char::len_utf8)
                        .filter(|n| b.get(i + 1 + n) == Some(&b'\''))
                        .map(|n| n + 2)
                };
                match len {
                    Some(len) => {
                        code.push_str("' '");
                        i += len;
                    }
                    None => {
                        code.push('\'');
                        i += 1;
                    }
                }
                continue;
            }

            // Code.
            if matches!(test, TestItem::None) && rest.starts_with(CFG_TEST) {
                test = TestItem::Pending {
                    braces,
                    brackets,
                    start: code.len(),
                };
                code.push_str(CFG_TEST);
                i += CFG_TEST.len();
                continue;
            }
            let c = b[i];
            match c {
                b'{' => {
                    if let TestItem::Pending {
                        braces: at,
                        brackets: br,
                        ..
                    } = test
                        && at == braces
                        && br == brackets
                    {
                        test = TestItem::Body { braces };
                    }
                    braces += 1;
                }
                b'}' => {
                    braces = braces.saturating_sub(1);
                    match test {
                        TestItem::Body { braces: at } if at == braces => test = TestItem::None,
                        TestItem::Pending { braces: at, .. } if braces < at => {
                            test = TestItem::None;
                        }
                        _ => {}
                    }
                }
                b'(' | b'[' => brackets += 1,
                b')' | b']' => brackets = brackets.saturating_sub(1),
                b';' | b',' => {
                    if let TestItem::Pending {
                        braces: at,
                        brackets: br,
                        start,
                    } = test
                        && at == braces
                        && br == brackets
                    {
                        let words: Vec<&str> = code[start..].split_whitespace().collect();
                        if let Some(k) = words.iter().position(|w| *w == "mod")
                            && let Some(name) = words.get(k + 1)
                        {
                            scan.test_modules.push(name.to_string());
                        }
                        test = TestItem::None;
                    }
                }
                b'\n' => line += 1,
                _ => {}
            }
            // `i` is at a char boundary; copy the whole char.
            let len = rest.chars().next().map_or(1, char::len_utf8);
            code.push_str(&rest[..len]);
            i += len;
        }
        scan
    }

    /// The files a `#[cfg(test)] mod name;` in `file` refers to.
    fn test_module_files(file: &Path, name: &str) -> [PathBuf; 2] {
        let parent = file.parent().expect("file has a directory");
        let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let dir = if matches!(stem, "mod" | "lib" | "main") {
            parent.to_path_buf()
        } else {
            parent.join(stem)
        };
        [
            dir.join(format!("{name}.rs")),
            dir.join(name).join("mod.rs"),
        ]
    }

    /// The structural guard lives in `RemoteCmd`, but only fires on an
    /// exercised path, and cannot see a `sudo` that never goes through
    /// `RemoteCmd` at all (an rsync `--rsync-path`, a local `Command`). This
    /// scan reads every production source in the workspace except the
    /// registry module and fails on a string literal that would put `sudo`
    /// into a command ([`scan_source`], [`literal_runs_sudo`]).
    #[test]
    fn no_sudo_outside_the_registry() {
        let crates_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates dir");
        let mut files = Vec::new();
        for krate in std::fs::read_dir(crates_dir).expect("read crates dir") {
            let src = krate.expect("crate entry").path().join("src");
            if src.is_dir() {
                rust_files(&src, &mut files);
            }
        }
        assert!(files.len() > 20, "scan found too few sources: {files:?}");

        let mut scans = Vec::new();
        let mut test_files = HashSet::new();
        for file in files {
            // The registry module itself: this file and its `grant` /
            // `verify` submodules, which render grants and build the probe.
            if file.ends_with("hlctrl-core/src/privileges.rs")
                || file
                    .parent()
                    .is_some_and(|d| d.ends_with("hlctrl-core/src/privileges"))
            {
                continue;
            }
            let scan = scan_source(&std::fs::read_to_string(&file).expect("read source"));
            for name in &scan.test_modules {
                test_files.extend(test_module_files(&file, name));
            }
            scans.push((file, scan));
        }
        // A lexer that lost track of a literal would swallow the rest of a
        // file and pass it unread; the workspace has thousands of
        // production literals.
        let literals: usize = scans.iter().map(|(_, s)| s.production_literals).sum();
        assert!(
            literals > 2000,
            "only {literals} production literals scanned"
        );
        assert!(
            test_files
                .iter()
                .any(|f| f.ends_with("files/redact/fixture_tests.rs") && f.is_file()),
            "the out-of-line test module was not recognised: {test_files:?}"
        );

        let offenders: Vec<String> = scans
            .iter()
            .filter(|(file, _)| !test_files.contains(file))
            .flat_map(|(file, scan)| {
                scan.offenders
                    .iter()
                    .map(move |(line, text)| format!("{}:{line}: {text:?}", file.display()))
            })
            .collect();
        assert!(
            offenders.is_empty(),
            "`sudo` outside crates/hlctrl-core/src/privileges.rs — declare the command with \
             hlctrl_core::elevated! and build it with ElevatedPattern::cmd():\n{}",
            offenders.join("\n")
        );
    }

    fn offending_lines(src: &str) -> Vec<usize> {
        scan_source(src).offenders.iter().map(|(l, _)| *l).collect()
    }

    /// A test module before production code ends at its closing brace: the
    /// production code after it is still scanned, and the test module's own
    /// command strings are not.
    #[test]
    fn scan_resumes_after_a_test_module_placed_before_production_code() {
        let src = r#"
#[cfg(test)]
mod tests {
    const CLOSE: &str = "}";
    const OPEN: char = '{';
    fn t<'a>(x: &'a str) { let _ = ("sudo zfs destroy p@x", x); }
}

fn production() {
    let _ = "sudo zfs destroy pool@x";
}
"#;
        assert_eq!(offending_lines(src), vec![10]);
    }

    /// Any `#[cfg(test)]` item is skipped to the end of its body, `;` or
    /// `,` — never further.
    #[test]
    fn scan_skips_each_test_only_item_and_nothing_past_it() {
        let src = r#"
#[cfg(test)]
#[async_trait::async_trait]
impl Runner for Local { fn f(&self) { let _ = "sudo cat /x"; } }
struct S {
    #[cfg(test)]
    nonce: Option<String>,
    cmd: &'static str,
}
#[cfg(test)]
mod fixture_tests;
const PROD: &str = "sudo";
"#;
        let scan = scan_source(src);
        assert_eq!(scan.test_modules, vec!["fixture_tests".to_string()]);
        assert_eq!(scan.offenders, vec![(12, "sudo".to_string())]);
    }

    /// User-facing prose that names the program, and paths that contain the
    /// word, are not commands.
    #[test]
    fn scan_ignores_prose_and_paths() {
        let src = r#"
fn messages() -> [&'static str; 5] {
    [
        "this needs passwordless sudo on the node",
        "it would run sudo, which is built only through ElevatedPattern::cmd()",
        "/etc/sudoers.d",
        "a value named like sudo is an ordinary argument",
        "pseudo-terminal",
    ]
}
// sudo zfs destroy in a comment
/* and sudo rm -rf in a block comment */
"#;
        assert_eq!(offending_lines(src), Vec::<usize>::new());
    }

    /// The violations the scan exists for: `sudo` at the start of a command
    /// string or after a shell operator, in an rsync `--rsync-path`, or as a
    /// constructor's program — through escapes and raw strings too.
    #[test]
    fn scan_flags_sudo_in_command_construction() {
        let src = r##"
fn violations(x: &str) {
    let _ = format!("sudo zfs destroy {x}");
    let _ = format!("true && sudo {x}");
    let _ = "--rsync-path=sudo rsync";
    let _ = Command::new("/usr/bin/sudo");
    let _ = RemoteCmd::new(&"wrapper sudo");
    let _ = "x=$(sudo cat /x)";
    let _ = r#"x; sudo tee "/a""#;
    let _ = "a \
             && sudo b";
}
"##;
        assert_eq!(offending_lines(src), vec![3, 4, 5, 6, 7, 8, 9, 10]);
    }

    #[test]
    fn unescape_resolves_what_word_splitting_sees() {
        assert_eq!(unescape(r#"a\nb\t\\\"c"#), "a\nb\t\\\"c");
        assert_eq!(unescape("a \\\n     b"), "a b");
        assert_eq!(unescape(r"\u{41}"), " {41}");
    }
}
