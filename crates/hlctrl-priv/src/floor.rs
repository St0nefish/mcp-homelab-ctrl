//! The compiled-in secrets floor (§8): what no policy can make readable.
//!
//! A **pure** module over path components. The helper checks it after
//! resolution, on the lexical path that resolution has proved real (§6.1).
//! The rules are the five rows of the §8 table, each with its wire `rule` id:
//!
//! | rule | match | effect |
//! |---|---|---|
//! | `secret_dir` | `<project>/secrets/**` | write-only |
//! | `secret_name` | well-known secret file names | write-only |
//! | `snapshot_dir` | any component `.zfs` or `.snapshots` | every op refuses |
//! | `docker_system` | `/**/docker/system/**` | every op refuses |
//! | `run_secrets` | `/run/secrets/**` | every op refuses |
//!
//! "Write-only" means content never leaves: `file.read` refuses, `dir.list`
//! shows name, kind, size and mtime only, `file.rename` refuses, and
//! `file.write`/`file.remove` accept `expect.absent`/`expect.any` only, never
//! a sha256 to compare against, and report no hash. Under `secret_dir`,
//! `file.write` refuses outright (content goes through `secret.*`).
//! `path.stat`, `file.attrs` and `dir.create` work as usual.

use crate::guard::{Namespace, Operation, Target};
use crate::path::NormPath;

/// The directory, directly inside a project directory, holding its secrets.
pub const SECRETS_DIR: &str = "secrets";

/// File names that are never readable wherever they appear.
pub const SECRET_FILE_NAMES: &[&str] = &[".htpasswd", "acme.json"];

/// Extensions that mark private key material.
pub const SECRET_EXTENSIONS: &[&str] = &["key", "pem", "p12", "pfx"];

/// Name prefixes that mark private key material.
pub const SECRET_NAME_PREFIXES: &[&str] = &["id_rsa", "id_ecdsa", "id_ed25519"];

/// Path components that open a filesystem's snapshot namespace.
pub const SNAPSHOT_DIRS: &[&str] = &[".zfs", ".snapshots"];

/// Declare a fieldless enum whose every variant has a fixed wire id. It
/// generates the enum, a total `id()` and `ALL`, which lists every variant
/// in declaration order and so cannot miss one.
macro_rules! id_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $name:ident {
            $($(#[$vmeta:meta])* $variant:ident => $id:literal,)+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        $vis enum $name {
            $($(#[$vmeta])* $variant,)+
        }

        impl $name {
            /// Every variant, in declaration order.
            pub const ALL: &'static [$name] = &[$($name::$variant,)+];

            /// The wire id.
            pub const fn id(self) -> &'static str {
                match self {
                    $($name::$variant => $id,)+
                }
            }
        }
    };
}
pub(crate) use id_enum;

id_enum! {
    /// One floor rule, by its wire id (the `rule` id in a `denied` error).
    pub enum FloorRule {
        SecretDir => "secret_dir",
        SecretName => "secret_name",
        SnapshotDir => "snapshot_dir",
        DockerSystem => "docker_system",
        RunSecrets => "run_secrets",
    }
}

impl FloorRule {
    /// The floor entry a compiled-in [`crate::guard::ALWAYS_BLOCKED`] pattern
    /// belongs to, by the pattern's text.
    pub fn for_hard_block(pattern: &str) -> FloorRule {
        if pattern.contains("docker/system") {
            FloorRule::DockerSystem
        } else {
            FloorRule::RunSecrets
        }
    }

    /// What the rule forbids.
    pub const fn effect(self) -> FloorEffect {
        match self {
            FloorRule::SecretDir | FloorRule::SecretName => FloorEffect::WriteOnly,
            FloorRule::SnapshotDir | FloorRule::DockerSystem | FloorRule::RunSecrets => {
                FloorEffect::Refuse
            }
        }
    }
}

impl std::fmt::Display for FloorRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id())
    }
}

/// The effect of a floor rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FloorEffect {
    /// Content never leaves the helper; metadata and writes through
    /// `secret.*` still work.
    WriteOnly,
    /// Every op refuses.
    Refuse,
}

/// Whether `name` is a well-known secret file name (`secret_name`, §8).
pub fn is_secret_file_name(name: &str) -> bool {
    if SECRET_FILE_NAMES
        .iter()
        .any(|n| n.eq_ignore_ascii_case(name))
    {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    if SECRET_NAME_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    if let Some((_, ext)) = name.rsplit_once('.')
        && SECRET_EXTENSIONS
            .iter()
            .any(|s| s.eq_ignore_ascii_case(ext))
    {
        return true;
    }
    false
}

/// Whether any of `components` opens a snapshot namespace (`snapshot_dir`).
pub fn has_snapshot_component<'a>(components: impl IntoIterator<Item = &'a str>) -> bool {
    components
        .into_iter()
        .any(|c| SNAPSHOT_DIRS.iter().any(|d| d.eq_ignore_ascii_case(c)))
}

/// Evaluate the floor for a target at `abs` (the real path, §6.1).
///
/// `project_rel` is the path relative to the root when that root holds
/// projects (`projects = true`), or `None`: the `secret_dir` rule applies to
/// a `secrets` directory at any depth below the top-level directory, i.e. any
/// component of such a path after the first.
///
/// Returns the most restrictive matching rule: a `Refuse` rule wins over a
/// `WriteOnly` one.
pub fn floor_for(abs: &NormPath, project_rel: Option<&[&str]>) -> Option<FloorRule> {
    let components = abs.components();
    // Refuse-everything rules first.
    if has_snapshot_component(components.iter().map(String::as_str)) {
        return Some(FloorRule::SnapshotDir);
    }
    for rule in crate::guard::hard_blocks() {
        if rule.namespace() == Namespace::Path && rule.covers(Target::Path(abs)) {
            return Some(FloorRule::for_hard_block(rule.source()));
        }
    }
    // Then the read floor. Case-insensitive, like every other floor name:
    // `SECRETS/` is a secrets directory.
    // A `secrets` directory at any depth below the top-level directory: a
    // project can lie at any depth beneath a projects root, so the floor
    // cannot assume it is the second component.
    if let Some(rel) = project_rel
        && rel
            .iter()
            .skip(1)
            .any(|c| c.eq_ignore_ascii_case(SECRETS_DIR))
    {
        return Some(FloorRule::SecretDir);
    }
    if let Some(name) = abs.file_name()
        && is_secret_file_name(name)
    {
        return Some(FloorRule::SecretName);
    }
    None
}

/// Every refuse-everything rule matching `abs`, in [`floor_for`]'s order
/// (`snapshot_dir` first, then the compiled-in hard blocks). For a caller
/// that may set one rule aside (the bind check's `docker_state` exception)
/// and must still see every other.
pub fn refusing_rules(abs: &NormPath) -> Vec<FloorRule> {
    let mut out = Vec::new();
    if has_snapshot_component(abs.components().iter().map(String::as_str)) {
        out.push(FloorRule::SnapshotDir);
    }
    for rule in crate::guard::hard_blocks() {
        if rule.namespace() == Namespace::Path && rule.covers(Target::Path(abs)) {
            out.push(FloorRule::for_hard_block(rule.source()));
        }
    }
    out
}

/// Whether `rule` lets `op` proceed. `None` always proceeds.
pub fn floor_permits(rule: Option<FloorRule>, op: Operation) -> bool {
    match rule.map(FloorRule::effect) {
        None => true,
        Some(FloorEffect::Refuse) => false,
        // A write-only floor stops content leaving; the caller decides what
        // "read" means for its op (file.read refuses, dir.list redacts).
        Some(FloorEffect::WriteOnly) => !matches!(op, Operation::Read),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> NormPath {
        NormPath::parse(s).unwrap()
    }

    #[test]
    fn floor_ids_are_distinct() {
        let mut ids: Vec<_> = FloorRule::ALL.iter().map(|r| r.id()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), FloorRule::ALL.len());
    }

    #[test]
    fn secret_file_names() {
        for n in [
            ".htpasswd",
            ".HTPASSWD",
            "acme.json",
            "server.key",
            "ca.PEM",
            "x.p12",
            "x.pfx",
            "id_rsa",
            "id_rsa.pub",
            "ID_ED25519_x",
        ] {
            assert!(is_secret_file_name(n), "{n}");
        }
        for n in ["compose.yaml", ".env", "keys.txt", "pem", "idrsa", "a.keyx"] {
            assert!(!is_secret_file_name(n), "{n}");
        }
    }

    #[test]
    fn snapshot_components_fold_case() {
        assert!(has_snapshot_component(["pool1", ".zfs", "snapshot"]));
        assert!(has_snapshot_component([".Snapshots"]));
        assert!(!has_snapshot_component(["zfs", "snapshots", ".zfsx"]));
    }

    #[test]
    fn floor_rules_by_precedence() {
        assert_eq!(
            floor_for(&p("/pool1/docker/app/.zfs/snapshot/x"), None),
            Some(FloorRule::SnapshotDir)
        );
        assert_eq!(
            floor_for(&p("/pool1/docker/system/abc"), None),
            Some(FloorRule::DockerSystem)
        );
        assert_eq!(
            floor_for(&p("/run/secrets/x"), None),
            Some(FloorRule::RunSecrets)
        );
        assert_eq!(
            floor_for(
                &p("/pool1/docker/app/secrets/db"),
                Some(&["app", "secrets", "db"])
            ),
            Some(FloorRule::SecretDir)
        );
        assert_eq!(
            floor_for(&p("/pool1/docker/app/secrets"), Some(&["app", "secrets"])),
            Some(FloorRule::SecretDir)
        );
        // A project can lie at any depth below the top-level directory, so a
        // `secrets` directory at any depth below it is a secrets directory.
        assert_eq!(
            floor_for(
                &p("/pool1/docker/app/config/secrets/x"),
                Some(&["app", "config", "secrets", "x"])
            ),
            Some(FloorRule::SecretDir)
        );
        assert_eq!(
            floor_for(
                &p("/pool1/docker/games/valheim/secrets/pw"),
                Some(&["games", "valheim", "secrets", "pw"])
            ),
            Some(FloorRule::SecretDir)
        );
        // Not below the top-level directory: the first component is the
        // top-level directory itself, whatever it is called.
        assert_eq!(
            floor_for(&p("/pool1/docker/secrets/x"), Some(&["secrets", "x"])),
            None
        );
        // Not a projects root: no secret_dir rule.
        assert_eq!(floor_for(&p("/pool3/app/secrets/db"), None), None);
        assert_eq!(
            floor_for(&p("/pool3/app/server.key"), None),
            Some(FloorRule::SecretName)
        );
        assert_eq!(floor_for(&p("/pool3/app/.env"), None), None);
    }

    #[test]
    fn effects() {
        assert!(floor_permits(None, Operation::Read));
        assert!(!floor_permits(Some(FloorRule::SecretDir), Operation::Read));
        assert!(floor_permits(Some(FloorRule::SecretDir), Operation::Mutate));
        assert!(!floor_permits(
            Some(FloorRule::SnapshotDir),
            Operation::Mutate
        ));
        assert!(!floor_permits(
            Some(FloorRule::DockerSystem),
            Operation::Read
        ));
    }
}
