//! The compiled-in secrets floor (§8): what no policy can make readable.
//!
//! A **pure** module over path components. The helper checks it after
//! resolution, on the lexical path that resolution has proved real (§6.1).
//! The rules are the rows of the §8 table, each with its wire `rule` id. Which
//! callers a rule binds, and in which direction, is [`refuses`], one const
//! table over every rule and both roles:
//!
//! | rule | match | effect | binds |
//! |---|---|---|---|
//! | `secret_dir` | `<project>/secrets/**` | write-only | every caller, every op |
//! | `secret_name` | `.htpasswd`, `acme.json`, `*.key`, `*.ppk`, `*.jks`, `*.keystore`, `*.p12`, `*.pfx`, `id_*` but not `id_*.pub` | write-only | every caller, every op |
//! | `secret_content` | a file holding a PEM or RFC 4716 private-key block, or a PuTTY key | write-only | every caller, every op |
//! | `snapshot_dir` | any component `.zfs` or `.snapshots` | refuse | writes: every caller; reads: tenants only |
//! | `docker_system` | `/**/docker/system/**` | refuse | mutations: every caller; reads: tenants only |
//! | `run_secrets` | `/run/secrets/**` | refuse | every caller, every op |
//! | `pseudo_fs` | `/proc/**`, `/sys/**`, `/dev/**` | refuse | every caller, every op |
//! | `helper_integrity` | the helper's own files (`crate::ops::integrity`) | refuse | writes: every caller; reads: tenants only |
//!
//! An admin therefore reads (and lists) inside a snapshot directory and
//! dockerd's `docker/system` tree; a tenant never does, and no caller writes
//! to either. No caller reads or writes the kernel's pseudo-filesystems or
//! device nodes (`pseudo_fs`): a read there can have side effects or block
//! the helper. No caller changes the helper's own files (`helper_integrity`):
//! its binary, policy, state, units and the controller's key file are changed
//! only by the channels built for them. That rule is judged by
//! `crate::ops::integrity` on the real path, because the set it covers
//! depends on where this process runs from; the table here only says whom it
//! binds. No root can lie there (`FORBIDDEN_ROOTS`), so only the admin's
//! absolute path form can name such a path. A secret floored inside a snapshot stays floored for an admin:
//! the lifted rule is set aside and the next matching rule judges the path
//! ([`floor_binding`]).
//!
//! "Write-only" means content never leaves: `file.read` refuses, `dir.list`
//! shows name, kind, size and mtime only, `file.rename` refuses, and
//! `file.write`/`file.remove` accept `expect.absent`/`expect.any` only, never
//! a sha256 to compare against, and report no hash. Under `secret_dir`,
//! `file.write` refuses outright (content goes through `secret.*`).
//! `path.stat`, `file.attrs` and `dir.create` work as usual.
//!
//! `secret_content` is judged on the bytes, not the path, so [`floor_for`]
//! never yields it: the ops that touch content ([`holds_private_key`] in
//! `file.read`, `file.write`, `file.remove` and `file.rename`) sniff the file
//! themselves. A listing does not sniff, so `dir.list` shows such a file's
//! full metadata; only its content (and its hash) is floored.

use crate::guard::{Namespace, Operation, Target};
use crate::path::NormPath;
use crate::proto::role::CallerKind;

/// The directory, directly inside a project directory, holding its secrets.
pub const SECRETS_DIR: &str = "secrets";

/// File names that are never readable wherever they appear: credential
/// stores whose content cannot be told apart from public material by a
/// sniff (`acme.json` holds the ACME account key as JSON, `.htpasswd` holds
/// password hashes).
pub const SECRET_FILE_NAMES: &[&str] = &[".htpasswd", "acme.json"];

/// Extensions of key files whose content [`holds_private_key`] cannot judge,
/// so they stay secret by name: the binary PKCS#12 stores (`p12`, `pfx`),
/// the Java key stores (`jks`, `keystore`), PuTTY keys (`ppk`), and `key`, a
/// private key in DER (binary, which no sniff reads) as often as in PEM.
pub const SECRET_EXTENSIONS: &[&str] = &["key", "ppk", "jks", "keystore", "p12", "pfx"];

/// The name prefix of an SSH identity (`id_rsa`, `id_ed25519`,
/// `id_ecdsa_sk`, ...). Such a file is a private key by name, whatever its
/// format; its public half ends in [`PUBLIC_KEY_EXTENSION`] and is public.
pub const SSH_IDENTITY_PREFIX: &str = "id_";

/// The extension of an SSH public key (`id_ed25519.pub`): public material.
pub const PUBLIC_KEY_EXTENSION: &str = "pub";

/// The most bytes a content sniff reads: 1 MiB. It equals the largest file
/// any helper op returns whole (`file.read`'s `max_bytes` bound, and the
/// whole-file bound `MAX_FILE_BYTES`, which is defined as this): a larger
/// file never leaves the helper, so nothing past this bound needs judging,
/// and a sniff never costs more than the read it guards.
pub const SNIFF_MAX_BYTES: u64 = 1024 * 1024;

/// The longest PEM label [`holds_private_key`] considers. The longest real
/// private-key label (`ENCRYPTED PRIVATE KEY`, `PGP PRIVATE KEY BLOCK`) is
/// well under it; the bound only stops a scan running to the end of a line.
const PEM_LABEL_MAX: usize = 64;

/// The top-level directories of the kernel's pseudo-filesystems and device
/// nodes (`pseudo_fs`).
pub const PSEUDO_FS_DIRS: &[&str] = &["proc", "sys", "dev"];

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
        SecretContent => "secret_content",
        SnapshotDir => "snapshot_dir",
        DockerSystem => "docker_system",
        RunSecrets => "run_secrets",
        PseudoFs => "pseudo_fs",
        HelperIntegrity => "helper_integrity",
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
            FloorRule::SecretDir | FloorRule::SecretName | FloorRule::SecretContent => {
                FloorEffect::WriteOnly
            }
            FloorRule::SnapshotDir
            | FloorRule::DockerSystem
            | FloorRule::RunSecrets
            | FloorRule::PseudoFs
            | FloorRule::HelperIntegrity => FloorEffect::Refuse,
        }
    }
}

impl std::fmt::Display for FloorRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id())
    }
}

/// Which way an op goes, as [`refuses`] reads it: [`Operation::is_mutating`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Read,
    Write,
}

impl Direction {
    const fn of(op: Operation) -> Self {
        if op.is_mutating() {
            Direction::Write
        } else {
            Direction::Read
        }
    }
}

/// Whether `rule` binds `op` for `caller`: `true`, its [`FloorEffect`]
/// applies (a `Refuse` rule refuses the op, a `WriteOnly` rule keeps the
/// content in); `false`, the rule is lifted for this caller in this
/// direction.
///
/// The single table of which floor rule holds for which role. Every arm
/// names its rule, direction and caller: there is no wildcard, so a new rule
/// cannot be added without deciding each cell.
pub const fn refuses(rule: FloorRule, op: Operation, caller: CallerKind) -> bool {
    use CallerKind::{Admin, Tenant};
    use Direction::{Read, Write};
    match (rule, Direction::of(op), caller) {
        // A write there creates or destroys a snapshot, corrupts dockerd's
        // layer store, or changes the helper's own files (which move only
        // through the homelab-state repo and `helper.update`): refused for every
        // role, whatever approved it.
        (
            FloorRule::SnapshotDir | FloorRule::DockerSystem | FloorRule::HelperIntegrity,
            Write,
            Admin | Tenant,
        ) => true,
        // A read is the owner's to make, not a grant's.
        (
            FloorRule::SnapshotDir | FloorRule::DockerSystem | FloorRule::HelperIntegrity,
            Read,
            Tenant,
        ) => true,
        (
            FloorRule::SnapshotDir | FloorRule::DockerSystem | FloorRule::HelperIntegrity,
            Read,
            Admin,
        ) => false,
        // A read of a pseudo-file or a device node can have side effects or
        // block; a write there reconfigures the kernel.
        (FloorRule::PseudoFs, Read | Write, Admin | Tenant) => true,
        // Secret content never leaves the helper, whoever asks.
        (
            FloorRule::RunSecrets
            | FloorRule::SecretDir
            | FloorRule::SecretName
            | FloorRule::SecretContent,
            Read | Write,
            Admin | Tenant,
        ) => true,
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

/// Whether `name` is a well-known secret file name (`secret_name`, §8):
/// [`SECRET_FILE_NAMES`], an extension in [`SECRET_EXTENSIONS`], or an SSH
/// identity ([`SSH_IDENTITY_PREFIX`]) that is not its `.pub` half.
/// Case-insensitive. The controller calls this same function, so the two
/// sides cannot disagree on a name.
pub fn is_secret_file_name(name: &str) -> bool {
    SECRET_FILE_NAMES
        .iter()
        .any(|n| n.eq_ignore_ascii_case(name))
        || is_key_file_name(name)
}

/// Whether `name` is a key file by name: an extension in
/// [`SECRET_EXTENSIONS`], or an SSH identity ([`SSH_IDENTITY_PREFIX`]) that
/// is not its `.pub` half. Case-insensitive. The part of
/// [`is_secret_file_name`] that names a private key, for the formats
/// [`holds_private_key`] cannot read.
pub fn is_key_file_name(name: &str) -> bool {
    let ext = name.rsplit_once('.').map(|(_, ext)| ext);
    if let Some(ext) = ext
        && SECRET_EXTENSIONS
            .iter()
            .any(|s| s.eq_ignore_ascii_case(ext))
    {
        return true;
    }
    name.get(..SSH_IDENTITY_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(SSH_IDENTITY_PREFIX))
        && !ext.is_some_and(|e| e.eq_ignore_ascii_case(PUBLIC_KEY_EXTENSION))
}

/// Whether `bytes` hold a private key in a text format (`secret_content`,
/// §8):
///
/// - a PEM block: a `-----BEGIN <label>-----` line whose label contains
///   `PRIVATE KEY`. That covers every variant (`PRIVATE KEY`, `RSA`, `EC`,
///   `DSA`, `OPENSSH`, `ENCRYPTED`, and PGP's `PRIVATE KEY BLOCK`);
/// - an RFC 4716 block: a `---- BEGIN <label> ----` line whose label
///   contains `PRIVATE KEY` (`SSH2 ENCRYPTED PRIVATE KEY`);
/// - a PuTTY key file: a `PuTTY-User-Key-File-` header.
///
/// A key at any offset counts, so a certificate chain with a key appended is
/// caught. Case-insensitive, and lenient on spacing: a near-PEM header is
/// judged secret rather than missed. A file holding only `CERTIFICATE` or
/// `PUBLIC KEY` blocks (`SSH2 PUBLIC KEY` among them) is not secret. A binary
/// key (DER, PKCS#12, a Java key store) is not sniffed; its name floors it
/// ([`is_secret_file_name`]).
///
/// The caller bounds `bytes` by [`SNIFF_MAX_BYTES`].
pub fn holds_private_key(bytes: &[u8]) -> bool {
    const BEGINS: &[&[u8]] = &[b"-----BEGIN", b"---- BEGIN"];
    const NEEDLE: &[u8] = b"PRIVATE KEY";
    const PUTTY: &[u8] = b"PuTTY-User-Key-File-";
    if find_ignore_case(bytes, PUTTY).is_some() {
        return true;
    }
    BEGINS.iter().any(|begin| {
        let mut rest = bytes;
        while let Some(at) = find_ignore_case(rest, begin) {
            rest = &rest[at + begin.len()..];
            let line_end = rest
                .iter()
                .take(PEM_LABEL_MAX + 5)
                .position(|&b| b == b'\n')
                .unwrap_or(rest.len().min(PEM_LABEL_MAX + 5));
            if find_ignore_case(&rest[..line_end], NEEDLE).is_some() {
                return true;
            }
        }
        false
    })
}

/// The offset of the first ASCII-case-insensitive occurrence of `needle`.
fn find_ignore_case(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

/// Whether a path relative to a projects root lies in a project's secrets
/// directory (`secret_dir`, §8): a `secrets` component, in any case, at any
/// depth below the top-level directory. A project can lie at any depth
/// beneath a projects root, so the rule cannot assume the `secrets`
/// directory is the second component; the first is the top-level directory
/// itself, whatever it is called. The controller calls this same function.
pub fn in_secrets_dir<S: AsRef<str>>(project_rel: &[S]) -> bool {
    project_rel
        .iter()
        .skip(1)
        .any(|c| c.as_ref().eq_ignore_ascii_case(SECRETS_DIR))
}

/// Whether any of `components` opens a snapshot namespace (`snapshot_dir`).
pub fn has_snapshot_component<'a>(components: impl IntoIterator<Item = &'a str>) -> bool {
    components
        .into_iter()
        .any(|c| SNAPSHOT_DIRS.iter().any(|d| d.eq_ignore_ascii_case(c)))
}

/// Whether `abs` lies in `/proc`, `/sys` or `/dev` (`pseudo_fs`), in any
/// case: a block over-matching is the safe direction.
pub fn in_pseudo_fs(abs: &NormPath) -> bool {
    abs.components()
        .first()
        .is_some_and(|c| PSEUDO_FS_DIRS.iter().any(|d| d.eq_ignore_ascii_case(c)))
}

/// The live paths `abs` may be a past copy of, when it lies inside a
/// snapshot directory: for each snapshot component, `abs` without it and the
/// snapshot's name (`<mp>/.zfs/snapshot/<s>/<rest>` is a copy of
/// `<mp>/<rest>`; `<dir>/.snapshots/<s>/<rest>` of `<dir>/<rest>`, and, for
/// snapper's `<dir>/.snapshots/<n>/snapshot/<rest>`, also of `<dir>/<rest>`).
/// Empty for a path in no snapshot, or for the snapshot directory itself.
///
/// A rule written for a live path (a block, a redaction) is applied to
/// these too when a caller reads inside a snapshot, so that the copy is held
/// to what the original is. The layout is guessed from the names alone, so
/// a candidate may be a path nothing was copied from; every caller of this
/// uses it only to refuse or to mask more, never less.
pub fn snapshot_live_paths(abs: &NormPath) -> Vec<NormPath> {
    let c = abs.components();
    let eq = |i: usize, name: &str| c.get(i).is_some_and(|s| s.eq_ignore_ascii_case(name));
    let without = |from: usize, to: usize| -> Option<NormPath> {
        if to >= c.len() {
            return None;
        }
        let kept: Vec<&str> = c[..from]
            .iter()
            .chain(&c[to..])
            .map(String::as_str)
            .collect();
        NormPath::parse(&format!("/{}", kept.join("/"))).ok()
    };
    let mut out = Vec::new();
    for i in 0..c.len() {
        if eq(i, ".zfs") && eq(i + 1, "snapshot") {
            out.extend(without(i, i + 3));
        } else if eq(i, ".snapshots") {
            out.extend(without(i, i + 2));
            if eq(i + 2, "snapshot") {
                out.extend(without(i, i + 3));
            }
        }
    }
    out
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
    floor_rules(abs, project_rel).into_iter().next()
}

/// The rule that judges `op` on `abs` for `caller`: the first of
/// [`floor_rules`] that binds it ([`refuses`]). A rule lifted for the caller
/// is set aside, so an admin reading `.zfs/snapshot/s/app/secrets/db` is
/// still judged by `secret_dir`.
pub fn floor_binding(
    abs: &NormPath,
    project_rel: Option<&[&str]>,
    op: Operation,
    caller: CallerKind,
) -> Option<FloorRule> {
    floor_rules(abs, project_rel)
        .into_iter()
        .find(|&rule| refuses(rule, op, caller))
}

/// The more restrictive of two judgements: a `Refuse` rule over a
/// `WriteOnly` one, and either over none. Between two of one effect, `a`.
pub fn stricter(a: Option<FloorRule>, b: Option<FloorRule>) -> Option<FloorRule> {
    match (a, b) {
        (Some(x), Some(y))
            if x.effect() != FloorEffect::Refuse && y.effect() == FloorEffect::Refuse =>
        {
            Some(y)
        }
        (Some(x), _) => Some(x),
        (None, y) => y,
    }
}

/// Every floor rule matching `abs`, most restrictive first: the
/// refuse-everything rules ([`refusing_rules`]), then the write-only ones
/// (`secret_dir`, `secret_name`).
pub fn floor_rules(abs: &NormPath, project_rel: Option<&[&str]>) -> Vec<FloorRule> {
    let mut out = refusing_rules(abs);
    // Then the read floor. Case-insensitive, like every other floor name:
    // `SECRETS/` is a secrets directory.
    if let Some(rel) = project_rel
        && in_secrets_dir(rel)
    {
        out.push(FloorRule::SecretDir);
    }
    if let Some(name) = abs.file_name()
        && is_secret_file_name(name)
    {
        out.push(FloorRule::SecretName);
    }
    out
}

/// Every refuse-everything rule matching `abs`, in [`floor_for`]'s order
/// (`pseudo_fs`, then `snapshot_dir`, then the compiled-in hard blocks). For a caller
/// that may set one rule aside (the bind check's `docker_state` exception)
/// and must still see every other.
pub fn refusing_rules(abs: &NormPath) -> Vec<FloorRule> {
    let mut out = Vec::new();
    if in_pseudo_fs(abs) {
        out.push(FloorRule::PseudoFs);
    }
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
            "ACME.JSON",
            "x.p12",
            "x.PFX",
            // Key formats no sniff can read are secret by name.
            "server.key",
            "SERVER.KEY",
            "putty.ppk",
            "trust.jks",
            "app.keystore",
            "id_rsa",
            "id_ed25519",
            "ID_ED25519_x",
            "id_ecdsa_sk",
            "id_rsa.old",
        ] {
            assert!(is_secret_file_name(n), "{n}");
        }
        // Public material and certificates are judged by content.
        for n in [
            "compose.yaml",
            ".env",
            "keys.txt",
            "key",
            "keystore.txt",
            "ca.PEM",
            "fullchain.pem",
            "server.crt",
            "id_rsa.pub",
            "ID_ED25519.PUB",
            "hid_x",
            "id",
        ] {
            assert!(!is_secret_file_name(n), "{n}");
        }
    }

    /// Every PEM private-key label, in a file of any name.
    #[test]
    fn every_pem_private_key_variant_is_secret_content() {
        for label in [
            "PRIVATE KEY",
            "RSA PRIVATE KEY",
            "EC PRIVATE KEY",
            "DSA PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
            "PGP PRIVATE KEY BLOCK",
        ] {
            let pem = format!("-----BEGIN {label}-----\nMIIBVQ==\n-----END {label}-----\n");
            assert!(holds_private_key(pem.as_bytes()), "{label}");
            // Case and CRLF line endings do not hide it.
            let lower = pem.to_ascii_lowercase().replace('\n', "\r\n");
            assert!(holds_private_key(lower.as_bytes()), "{label} lowercase");
        }
    }

    /// The text key formats beside PEM: RFC 4716 and PuTTY.
    #[test]
    fn rfc4716_and_putty_private_keys_are_secret_content() {
        for key in [
            "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nComment: \"x\"\nP2/56w==\n\
             ---- END SSH2 ENCRYPTED PRIVATE KEY ----\n",
            "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\nAAAA\n",
            "PuTTY-User-Key-File-2: ssh-rsa\nEncryption: aes256-cbc\n",
        ] {
            assert!(holds_private_key(key.as_bytes()), "{key}");
            assert!(
                holds_private_key(key.to_ascii_lowercase().as_bytes()),
                "{key}"
            );
        }
        let public = "---- BEGIN SSH2 PUBLIC KEY ----\nAAAAB3Nza\n---- END SSH2 PUBLIC KEY ----\n";
        assert!(!holds_private_key(public.as_bytes()));
    }

    #[test]
    fn public_material_is_not_secret_content() {
        let cert = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        let chain = format!("{cert}{cert}");
        let public = "-----BEGIN PUBLIC KEY-----\nMCow\n-----END PUBLIC KEY-----\n";
        let ssh_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA user@host\n";
        for c in [
            cert,
            chain.as_str(),
            public,
            ssh_pub,
            "",
            "PRIVATE KEY",
            "-----BEGIN",
        ] {
            assert!(!holds_private_key(c.as_bytes()), "{c:?}");
        }
        // The label must be on the BEGIN line: a later mention is prose.
        assert!(!holds_private_key(
            format!("{cert}a PRIVATE KEY lives elsewhere\n").as_bytes()
        ));
    }

    #[test]
    fn a_certificate_with_a_key_appended_is_secret_content() {
        let mixed = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n\
                     -----BEGIN EC PRIVATE KEY-----\nMHcC\n-----END EC PRIVATE KEY-----\n";
        assert!(holds_private_key(mixed.as_bytes()));
    }

    #[test]
    fn secrets_dir_components_fold_case_below_the_top_level() {
        assert!(in_secrets_dir(&["app", "secrets", "db"]));
        assert!(in_secrets_dir(&["app", "SECRETS", "db"]));
        assert!(in_secrets_dir(&["app", "conf", "Secrets"]));
        assert!(!in_secrets_dir(&["secrets", "x"]));
        assert!(!in_secrets_dir(&["app", "secrets.d", "x"]));
        assert!(!in_secrets_dir::<&str>(&[]));
    }

    #[test]
    fn sniff_bound_covers_every_whole_read() {
        assert!(u64::from(crate::proto::fs_ops::MaxBytes::MAX) <= SNIFF_MAX_BYTES);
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
            floor_for(&p("/pool3/app/acme.json"), None),
            Some(FloorRule::SecretName)
        );
        // A key format no sniff reads is floored by its name.
        assert_eq!(
            floor_for(&p("/pool3/app/server.key"), None),
            Some(FloorRule::SecretName)
        );
        // A certificate's name does not floor it; a key inside it would
        // (`file.read` sniffs the content).
        assert_eq!(floor_for(&p("/pool3/app/fullchain.pem"), None), None);
        assert_eq!(floor_for(&p("/pool3/app/.env"), None), None);
    }

    /// The role table, cell by cell.
    #[test]
    fn refuses_by_rule_direction_and_role() {
        use CallerKind::{Admin, Tenant};
        let reads = [Operation::Read, Operation::Enumerate];
        let writes = [Operation::Mutate, Operation::Destroy, Operation::Snapshot];
        for rule in [
            FloorRule::SnapshotDir,
            FloorRule::DockerSystem,
            FloorRule::HelperIntegrity,
        ] {
            for op in reads {
                assert!(!refuses(rule, op, Admin), "{rule} {op} admin");
                assert!(refuses(rule, op, Tenant), "{rule} {op} tenant");
            }
            for op in writes {
                assert!(refuses(rule, op, Admin), "{rule} {op} admin");
                assert!(refuses(rule, op, Tenant), "{rule} {op} tenant");
            }
        }
        for rule in [
            FloorRule::RunSecrets,
            FloorRule::PseudoFs,
            FloorRule::SecretDir,
            FloorRule::SecretName,
            FloorRule::SecretContent,
        ] {
            for op in reads.into_iter().chain(writes) {
                assert!(refuses(rule, op, Admin), "{rule} {op} admin");
                assert!(refuses(rule, op, Tenant), "{rule} {op} tenant");
            }
        }
    }

    #[test]
    fn a_lifted_rule_falls_through_to_the_next() {
        use CallerKind::{Admin, Tenant};
        let snap = p("/pool1/docker/.zfs/snapshot/s/app/secrets/db");
        let rel = [".zfs", "snapshot", "s", "app", "secrets", "db"];
        assert_eq!(
            floor_rules(&snap, Some(&rel)),
            [FloorRule::SnapshotDir, FloorRule::SecretDir]
        );
        assert_eq!(
            floor_binding(&snap, Some(&rel), Operation::Read, Admin),
            Some(FloorRule::SecretDir)
        );
        assert_eq!(
            floor_binding(&snap, Some(&rel), Operation::Read, Tenant),
            Some(FloorRule::SnapshotDir)
        );
        assert_eq!(
            floor_binding(&snap, Some(&rel), Operation::Mutate, Admin),
            Some(FloorRule::SnapshotDir)
        );
        let plain = p("/pool1/docker/.zfs/snapshot/s/app/compose.yaml");
        assert_eq!(floor_binding(&plain, None, Operation::Read, Admin), None);
        let system = p("/pool1/docker/system/abc/layer");
        assert_eq!(floor_binding(&system, None, Operation::Read, Admin), None);
        assert_eq!(
            floor_binding(&system, None, Operation::Read, Tenant),
            Some(FloorRule::DockerSystem)
        );
        assert_eq!(
            floor_binding(&p("/run/secrets/x"), None, Operation::Read, Admin),
            Some(FloorRule::RunSecrets)
        );
    }

    #[test]
    fn snapshot_copies_map_back_to_their_live_paths() {
        let live = |s: &str| -> Vec<String> {
            snapshot_live_paths(&p(s))
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            live("/pool1/docker/.zfs/snapshot/s1/app/config.yml"),
            ["/pool1/docker/app/config.yml"]
        );
        assert_eq!(
            live("/pool1/docker/app/.ZFS/Snapshot/s1/config.yml"),
            ["/pool1/docker/app/config.yml"]
        );
        assert_eq!(
            live("/srv/app/.snapshots/pre-x/config.yml"),
            ["/srv/app/config.yml"]
        );
        assert_eq!(
            live("/srv/app/.snapshots/3/snapshot/config.yml"),
            ["/srv/app/snapshot/config.yml", "/srv/app/config.yml"]
        );
        // The snapshot directory itself, and a path in no snapshot, copy
        // nothing.
        for s in [
            "/pool1/docker/.zfs",
            "/pool1/docker/.zfs/snapshot",
            "/pool1/docker/.zfs/snapshot/s1",
            "/srv/app/.snapshots",
            "/pool1/docker/app/config.yml",
        ] {
            assert!(live(s).is_empty(), "{s}");
        }
    }

    #[test]
    fn pseudo_filesystems_are_refused_at_the_top_level_only() {
        for path in [
            "/proc",
            "/proc/self/status",
            "/sys/kernel",
            "/dev/sda",
            "/DEV/null",
        ] {
            assert_eq!(
                refusing_rules(&p(path)).first(),
                Some(&FloorRule::PseudoFs),
                "{path}"
            );
            assert_eq!(FloorRule::PseudoFs.effect(), FloorEffect::Refuse);
        }
        for path in ["/", "/etc/proc", "/srv/dev/x", "/devices", "/system"] {
            assert!(!in_pseudo_fs(&p(path)), "{path}");
        }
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
