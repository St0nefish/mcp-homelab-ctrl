//! Render the registry as the grant a node needs.
//!
//! [`render`] produces one rule per [`ElevatedPattern`]: the program's
//! absolute path on a [`Platform`], the pattern's fixed words, and a trailing
//! glob standing for its holes. sudo's glob does not match an empty argument
//! list, so a pattern with holes has a value hole every call site fills, and
//! a command run only one exact way (`btrfs filesystem show --raw`) is a
//! pattern of fixed words and no holes, whose rule has no glob and matches
//! exactly that command line. Either way the grant probe
//! ([`super::verify::probe_cmd`]) sends what the rule requires.
//!
//! The glob follows the kind of the pattern's last hole
//! ([`HoleKind::grant_glob`](super::HoleKind::grant_glob)): `*` in general,
//! `*@*` where the operands end in a ZFS snapshot, so `zfs destroy *@*`
//! cannot match a bare dataset (`zfs destroy pool/app`).
//!
//! **A rule scopes the verb and at most the operand's shape, never the
//! flags.** sudo joins the arguments into one string before matching, so
//! every glob admits any flags as well as any operands of that shape
//! (`docs/filesystem-privileges.md` §4). Which flags and values reach a
//! command is decided by this codebase — the fixed command shapes and the
//! path guard — never by the rule.

use std::fmt::Write as _;

use super::{ELEVATED_PATTERNS, ElevatedPattern, Program};
use crate::error::SshError;
use crate::remote_cmd::validate_identifier;

/// Output syntax of [`render`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantFormat {
    /// A sudoers fragment, for `/etc/sudoers.d/`.
    Sudoers,
    /// A Nix list, the value of NixOS's `security.sudo.extraRules`.
    Nix,
}

/// Where a node's binaries live, so a rule can name each by absolute path.
///
/// **These paths are asserted, not read from a node.** They are the standard
/// locations for each distribution's packages; a node that installs a binary
/// elsewhere needs its rule adjusted. `hlctrl privileges --check` (the
/// `homelab_privileges` tool) asks the node's own sudo whether each command,
/// resolved the way the tooling runs it, is granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// Debian and Ubuntu with a merged `/usr`: system tools (`zfs`) in
    /// `/usr/sbin`, everything else in `/usr/bin`.
    Debian,
    /// NixOS: every system package is linked into
    /// `/run/current-system/sw/bin`.
    Nixos,
}

impl Platform {
    /// The directory `program` is installed in on this platform.
    const fn bin_dir(self, program: Program) -> &'static str {
        match (self, program) {
            // ZFS's userland is a system tool, packaged into sbin.
            (Platform::Debian, Program::Zfs) => "/usr/sbin",
            (Platform::Debian, _) => "/usr/bin",
            (Platform::Nixos, _) => "/run/current-system/sw/bin",
        }
    }

    /// Absolute path of `program` on this platform: its directory
    /// joined with [`Program::name`]. Asserted, not verified: see
    /// [`Platform`].
    pub fn path(self, program: Program) -> String {
        format!("{}/{}", self.bin_dir(program), program.name())
    }

    /// The name `--platform` takes.
    pub const fn name(self) -> &'static str {
        match self {
            Platform::Debian => "debian",
            Platform::Nixos => "nixos",
        }
    }
}

/// The account a rendered grant is for: a validated identifier
/// (`[A-Za-z0-9._-]`, at most 64 characters, no leading `-`), so it can be
/// written into a sudoers rule or a Nix string without escaping, and never
/// sudoers' `ALL`, which would grant every user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantUser(String);

impl GrantUser {
    pub fn parse(user: &str) -> Result<Self, SshError> {
        validate_identifier("user", user)?;
        if user == "ALL" {
            return Err(SshError::Quote(
                "invalid user identifier \"ALL\": sudoers reads it as every user".to_string(),
            ));
        }
        Ok(Self(user.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The registry sorted by id, so rendered output is stable regardless of
/// link order.
pub(crate) fn sorted_patterns() -> Vec<&'static ElevatedPattern> {
    let mut patterns: Vec<&'static ElevatedPattern> = ELEVATED_PATTERNS.iter().collect();
    patterns.sort_unstable_by_key(|p| p.id);
    patterns
}

/// The command half of one rule: `<abs path> <fixed…> <glob>`, where the glob
/// is the last hole's [`HoleKind::grant_glob`](super::HoleKind::grant_glob)
/// (`*`, or `*@*` when the operands end in a ZFS snapshot); no glob for a
/// pattern without holes.
pub fn rule_command(pattern: &ElevatedPattern, platform: Platform) -> String {
    let mut command = platform.path(pattern.program);
    for word in pattern.fixed {
        command.push(' ');
        command.push_str(word.as_str());
    }
    if let Some(last) = pattern.holes.last() {
        command.push(' ');
        command.push_str(last.grant_glob());
    }
    command
}

/// Render every registered pattern as a grant for `user` on `platform`.
pub fn render(format: GrantFormat, platform: Platform, user: &GrantUser) -> String {
    let format_name = match format {
        GrantFormat::Sudoers => "sudoers",
        GrantFormat::Nix => "nix",
    };
    let mut out = String::new();
    let header = [
        format!(
            "hlctrl privilege grant for `{}` ({format_name}, platform {}).",
            user.as_str(),
            platform.name()
        ),
        format!(
            "Generated by `hlctrl privileges --format {format_name} --platform {}`; regenerate \
             rather than edit.",
            platform.name()
        ),
        "Binary paths are the platform's standard locations, not read from a node:".to_string(),
        "confirm with `hlctrl privileges --check`.".to_string(),
        "Each glob admits any flags; `*@*` narrows only the operand to a snapshot name."
            .to_string(),
        "A rule scopes the verb, never the flags (docs/filesystem-privileges.md §4).".to_string(),
    ];
    match format {
        GrantFormat::Sudoers => {
            for line in &header {
                let _ = writeln!(out, "# {line}");
            }
            for p in sorted_patterns() {
                let _ = writeln!(out);
                let _ = writeln!(out, "# {}: {}", p.id, p.purpose);
                let _ = writeln!(
                    out,
                    "{} ALL=(root) NOPASSWD: {}",
                    user.as_str(),
                    rule_command(p, platform)
                );
            }
        }
        GrantFormat::Nix => {
            for line in &header {
                let _ = writeln!(out, "# {line}");
            }
            let _ = writeln!(out, "# Value for `security.sudo.extraRules`.");
            let _ = writeln!(out, "[");
            let _ = writeln!(out, "  {{");
            let _ = writeln!(out, "    users = [ \"{}\" ];", user.as_str());
            let _ = writeln!(out, "    runAs = \"root\";");
            let _ = writeln!(out, "    commands = [");
            for p in sorted_patterns() {
                let _ = writeln!(out, "      # {}: {}", p.id, p.purpose);
                let _ = writeln!(
                    out,
                    "      {{ command = \"{}\"; options = [ \"NOPASSWD\" ]; }}",
                    rule_command(p, platform)
                );
            }
            let _ = writeln!(out, "    ];");
            let _ = writeln!(out, "  }}");
            let _ = writeln!(out, "]");
        }
    }
    out
}

/// The Markdown table `docs/filesystem-privileges.md` carries between its
/// `<!-- BEGIN GENERATED privileges -->` / `<!-- END GENERATED privileges -->`
/// markers. A test compares the two, so the document cannot drift from the
/// registry. The table is wrapped in blank lines, as Markdown lint requires
/// around a table.
pub fn render_doc_block() -> String {
    let mut out = String::from("\n");
    let _ = writeln!(
        out,
        "| Pattern | Command | Arguments | Nodes | Declared in | Purpose |"
    );
    let _ = writeln!(out, "|---|---|---|---|---|---|");
    for p in sorted_patterns() {
        let args = if p.holes.is_empty() {
            "none".to_string()
        } else {
            p.holes
                .iter()
                .map(|h| h.label())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(
            out,
            "| `{}` | `{}` | {} | {} | `{}` | {} |",
            p.id,
            p.prefix(),
            args,
            p.scope.label(),
            p.declared_in,
            p.purpose
        );
    }
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deployer() -> GrantUser {
        GrantUser::parse("deployer").expect("valid user")
    }

    #[test]
    fn sudoers_debian_snapshot() {
        insta::assert_snapshot!(render(GrantFormat::Sudoers, Platform::Debian, &deployer()));
    }

    #[test]
    fn sudoers_nixos_snapshot() {
        insta::assert_snapshot!(render(GrantFormat::Sudoers, Platform::Nixos, &deployer()));
    }

    #[test]
    fn nix_nixos_snapshot() {
        insta::assert_snapshot!(render(GrantFormat::Nix, Platform::Nixos, &deployer()));
    }

    /// A new pattern gets a rule without anyone editing the renderer.
    #[test]
    fn every_pattern_has_a_rule_in_every_format() {
        for format in [GrantFormat::Sudoers, GrantFormat::Nix] {
            for platform in [Platform::Debian, Platform::Nixos] {
                let text = render(format, platform, &deployer());
                for p in ELEVATED_PATTERNS.iter() {
                    let command = rule_command(p, platform);
                    assert!(
                        text.contains(&format!("# {}: ", p.id)) && text.contains(&command),
                        "{format:?}/{platform:?}: {} ({command}) missing from:\n{text}",
                        p.id
                    );
                }
            }
        }
    }

    /// sudoers gives `,` `:` `=` `\` meaning inside a command; Nix gives `"`
    /// `\` `$` meaning inside a string. None may appear unescaped.
    #[test]
    fn rule_commands_need_no_escaping() {
        for platform in [Platform::Debian, Platform::Nixos] {
            for p in ELEVATED_PATTERNS.iter() {
                let command = rule_command(p, platform);
                assert!(
                    !command.contains([',', ':', '=', '\\', '"', '$']),
                    "{}: {command:?}",
                    p.id
                );
                assert!(command.starts_with('/'), "{}: {command:?}", p.id);
                assert!(
                    command.ends_with(" *")
                        || command.ends_with(" *@*")
                        || (p.holes.is_empty() && !command.contains('*')),
                    "{}: a glob for a pattern with holes, none without: {command:?}",
                    p.id
                );
            }
        }
    }

    /// A snapshot operand renders `*@*`, so the rule cannot match a bare
    /// dataset; every other pattern keeps `*`.
    #[test]
    fn snapshot_holes_render_a_snapshot_glob() {
        let rule = |id: &str| {
            let p = ELEVATED_PATTERNS
                .iter()
                .find(|p| p.id == id)
                .expect("registered");
            rule_command(p, Platform::Debian)
        };
        assert_eq!(rule("ZFS_DESTROY"), "/usr/sbin/zfs destroy *@*");
        assert_eq!(rule("ZFS_SNAPSHOT"), "/usr/sbin/zfs snapshot *@*");
        assert_eq!(rule("ZFS_ROLLBACK"), "/usr/sbin/zfs rollback *@*");
        assert_eq!(rule("ZFS_CREATE"), "/usr/sbin/zfs create *");
        assert_eq!(rule("CHOWN"), "/usr/bin/chown *");
        assert_eq!(
            rule("BTRFS_FILESYSTEM_SHOW"),
            "/usr/bin/btrfs filesystem show --raw"
        );
    }

    #[test]
    fn grant_user_is_validated() {
        assert!(GrantUser::parse("deployer").is_ok());
        assert!(GrantUser::parse("ALL").is_err());
        assert!(GrantUser::parse("").is_err());
        assert!(GrantUser::parse("-x").is_err());
        assert!(GrantUser::parse("a b").is_err());
        assert!(GrantUser::parse("a,b").is_err());
        assert!(GrantUser::parse("a\"b").is_err());
    }

    /// The generated block in `docs/filesystem-privileges.md` matches the
    /// registry. On failure, replace the block with this test's `expected`.
    #[test]
    fn filesystem_privileges_doc_is_in_sync() {
        const BEGIN: &str = "<!-- BEGIN GENERATED privileges -->\n";
        const END: &str = "<!-- END GENERATED privileges -->";
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/filesystem-privileges.md");
        let doc = std::fs::read_to_string(&path).expect("read docs/filesystem-privileges.md");
        let start = doc.find(BEGIN).expect("BEGIN GENERATED privileges marker") + BEGIN.len();
        let end = doc[start..]
            .find(END)
            .expect("END GENERATED privileges marker")
            + start;
        let expected = render_doc_block();
        assert_eq!(
            &doc[start..end],
            expected,
            "docs/filesystem-privileges.md's generated privileges block is stale; replace it \
             with:\n{expected}"
        );
    }
}
