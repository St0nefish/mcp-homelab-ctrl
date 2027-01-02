//! `helper_integrity`: the helper's own files, which no file op changes for
//! any caller.
//!
//! The helper runs as root and is the only thing that can change a node, so
//! the files that decide what it is and what it may do are not the file
//! tools' to change, however a change was approved. They move through the
//! channels built for them: the policy through the homelab-state repo
//! (`policy.sync`), the binary through `helper.update`, and the packaging
//! files through the node's own provisioning.
//!
//! The rule is judged in [`super::check_abs`] on the real path, after the
//! resolver has refused every symlink, so it binds the root form and the
//! absolute form alike; an absolute path at or beneath a policy root takes
//! the root's route and meets the same check. [`HelperFiles::judge`] is its
//! one decision:
//!
//! - A mutation (any op that changes the node) of a protected path, or of
//!   anything beneath a protected tree, is refused for every role.
//! - A mutation of an ancestor directory of a protected path is refused too:
//!   renaming, removing or re-owning `/etc/ssh` moves `authorized_keys.d`
//!   with it. Only `dir.create` is let through an existing ancestor, which it
//!   leaves untouched.
//! - A read stays an admin's to make (the policy, the units and the state are
//!   readable); a tenant's is refused ([`crate::floor::refuses`]). A
//!   credential the helper holds (the registry token, the policy repo's git
//!   credentials) is write-only for an admin as well, as a secret by name.
//!
//! Names are compared case-insensitively, as every floor name is: over-
//! matching is the safe direction.

use std::sync::OnceLock;

use crate::floor::{FloorRule, refuses};
use crate::guard::Operation;
use crate::path::NormPath;
use crate::policy::load::DEFAULT_POLICY_PATH;
use crate::proto::role::CallerKind;

use super::Runtime;
use super::policy::{
    CONFIG_CREDENTIALS_PATH, CONFIG_DIR_ENV, CONFIG_SIGNERS_PATH, DEFAULT_CONFIG_DIR,
};
use super::update::{InstalledBinary, REGISTRY_TOKEN_PATH};

/// The helper's state: the baseline store (`crate::baseline::store::BASELINE_DIR`)
/// and anything else it keeps across runs. `packaging/systemd/hlctrl-priv.tmpfiles.conf`
/// creates it.
pub const STATE_DIR: &str = "/var/lib/hlctrl-priv";

/// The helper's runtime directory: the lock and holder records
/// (`crate::lock::LockDirs::system`). `packaging/systemd/hlctrl-priv.tmpfiles.conf`
/// creates it.
pub const RUN_DIR: &str = "/run/hlctrl-priv";

/// The socket the connection instances are started from: `ListenStream` in
/// `packaging/systemd/hlctrl-priv.socket`.
pub const SOCKET_PATH: &str = "/run/hlctrl-priv.sock";

/// Where the binary is installed unless the packaging is told otherwise:
/// `ExecStart` in `packaging/systemd/hlctrl-priv@.service` and `ForceCommand`
/// in `packaging/sshd/50-hlctrl.conf`. The running binary's own resolved path
/// is protected too.
pub const PACKAGED_BINARY: &str = "/usr/local/libexec/hlctrl-priv";

/// The units the Ansible role installs (`packaging/ansible/hlctrl-priv`,
/// task "Install the systemd units"): the socket and the service template.
pub const UNIT_FILES: &[&str] = &[
    "/etc/systemd/system/hlctrl-priv.socket",
    "/etc/systemd/system/hlctrl-priv@.service",
];

/// The service's drop-in directory (`hlctrl-priv@.service.d`: `ExecStart`
/// and `HLCTRL_POLICY_PATH`), installed by the Ansible role.
pub const UNIT_DROPIN_DIR: &str = "/etc/systemd/system/hlctrl-priv@.service.d";

/// `packaging/systemd/hlctrl-priv.tmpfiles.conf` as the Ansible role installs
/// it.
pub const TMPFILES_PATH: &str = "/etc/tmpfiles.d/hlctrl-priv.conf";

/// The sysctl file that holds `fs.protected_hardlinks=1`, which the helper's
/// startup checks require (installed by the Ansible role).
pub const SYSCTL_PATH: &str = "/etc/sysctl.d/60-hlctrl-priv.conf";

/// The sshd drop-in with the `Match User hlctrl` block:
/// `packaging/sshd/50-hlctrl.conf`.
pub const SSHD_DROPIN_PATH: &str = "/etc/ssh/sshd_config.d/50-hlctrl.conf";

/// The `hlctrl` login's keys: `AuthorizedKeysFile /etc/ssh/authorized_keys.d/%u`
/// in `packaging/sshd/50-hlctrl.conf`, for the user `hlctrl`.
pub const AUTHORIZED_KEYS_PATH: &str = "/etc/ssh/authorized_keys.d/hlctrl";

/// How far a protected path reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// That path alone.
    File,
    /// That path and everything beneath it.
    Tree,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    path: NormPath,
    reach: Reach,
    /// A credential: unreadable for an admin too.
    secret: bool,
}

impl Entry {
    fn covers(&self, abs: &NormPath) -> bool {
        match self.reach {
            Reach::File => same(abs.components(), self.path.components()),
            Reach::Tree => starts_with(abs.components(), self.path.components()),
        }
    }

    /// Whether `abs` is a directory above this entry's path.
    fn below(&self, abs: &NormPath) -> bool {
        let c = abs.components();
        c.len() < self.path.components().len() && starts_with(self.path.components(), c)
    }
}

fn same(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && starts_with(a, b)
}

fn starts_with(path: &[String], prefix: &[String]) -> bool {
    path.len() >= prefix.len()
        && path
            .iter()
            .zip(prefix)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
}

/// The set of paths `helper_integrity` protects on this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperFiles {
    entries: Vec<Entry>,
}

impl HelperFiles {
    /// The set for a helper that loaded its policy from `policy_path`, whose
    /// config clone is `config_dir` (the value of [`CONFIG_DIR_ENV`], or the
    /// default) and whose own binary is `binary`, when it can be named.
    pub fn new(policy_path: &str, config_dir: Option<&str>, binary: Option<&str>) -> Self {
        let mut set = Self {
            entries: Vec::new(),
        };
        // The binary and its directory, where `helper.update` stages the new
        // release (`<binary>.new`, `<binary>.new.sig`).
        for bin in [Some(PACKAGED_BINARY), binary].into_iter().flatten() {
            set.add(bin, Reach::File, false);
            set.add_parent(bin, Reach::Tree);
        }
        // The policy file, its directory, and the update public key it holds.
        for policy in [DEFAULT_POLICY_PATH, policy_path] {
            set.add(policy, Reach::File, false);
            set.add_parent(policy, Reach::Tree);
        }
        // The clone the policy comes from, and the directory a bootstrap
        // clones into first.
        let config = config_dir.unwrap_or(DEFAULT_CONFIG_DIR);
        set.add(config, Reach::Tree, false);
        set.add(&format!("{config}.bootstrap"), Reach::Tree, false);
        // What the helper keeps and what the packaging installs.
        set.add(STATE_DIR, Reach::Tree, false);
        set.add(RUN_DIR, Reach::Tree, false);
        set.add(SOCKET_PATH, Reach::File, false);
        for unit in UNIT_FILES {
            set.add(unit, Reach::File, false);
        }
        set.add(UNIT_DROPIN_DIR, Reach::Tree, false);
        set.add(TMPFILES_PATH, Reach::File, false);
        set.add(SYSCTL_PATH, Reach::File, false);
        set.add(SSHD_DROPIN_PATH, Reach::File, false);
        set.add(AUTHORIZED_KEYS_PATH, Reach::File, false);
        // The keys whose signatures endorse a synced policy: readable (they
        // are public keys), never writable through an op.
        set.add(CONFIG_SIGNERS_PATH, Reach::File, false);
        // The credentials of the helper's own fetches.
        set.add(REGISTRY_TOKEN_PATH, Reach::File, true);
        set.add(CONFIG_CREDENTIALS_PATH, Reach::File, true);
        // What the `kube.*` ops read and change the cluster with.
        set.add(crate::kube::READ_KUBECONFIG_PATH, Reach::File, true);
        set.add(crate::kube::DEPLOY_KUBECONFIG_PATH, Reach::File, true);
        set
    }

    /// The set of the process serving `rt`: its policy path, the configured
    /// config directory and the binary it is running from.
    pub fn of(rt: &Runtime) -> Self {
        static BINARY: OnceLock<Option<String>> = OnceLock::new();
        let binary = BINARY.get_or_init(|| InstalledBinary::running().ok().map(|b| b.path()));
        let dir = std::env::var_os(CONFIG_DIR_ENV).and_then(|d| d.into_string().ok());
        Self::new(&rt.policy_path, dir.as_deref(), binary.as_deref())
    }

    fn add(&mut self, path: &str, reach: Reach, secret: bool) {
        // A path that does not parse cannot be named by an op either.
        if let Ok(path) = NormPath::parse(path) {
            // A tree at `/` would be the whole node: never a protected
            // directory, whatever the configuration says.
            if reach == Reach::Tree && path.components().is_empty() {
                return;
            }
            let entry = Entry {
                path,
                reach,
                secret,
            };
            if !self.entries.contains(&entry) {
                self.entries.push(entry);
            }
        }
    }

    fn add_parent(&mut self, path: &str, reach: Reach) {
        if let Ok(norm) = NormPath::parse(path) {
            let c = norm.components();
            if c.len() > 1 {
                self.add(&format!("/{}", c[..c.len() - 1].join("/")), reach, false);
            }
        }
    }

    /// The rule that refuses `op` on `abs` for `caller`, if any:
    /// [`FloorRule::HelperIntegrity`] for a protected path (or, for a
    /// mutation, an ancestor of one when `ancestors` is set), and
    /// [`FloorRule::SecretName`] for an admin's read of a credential.
    ///
    /// A path inside a snapshot directory is judged as every live path it
    /// may be a copy of ([`crate::floor::snapshot_live_paths`]) as well, the
    /// stricter answer winning: `/root/.zfs/snapshot/s/.config/hlctrl/registry-token`
    /// is the registry token.
    pub fn judge(
        &self,
        abs: &NormPath,
        op: Operation,
        caller: CallerKind,
        ancestors: bool,
    ) -> Option<FloorRule> {
        crate::floor::snapshot_live_paths(abs)
            .iter()
            .fold(self.judge_one(abs, op, caller, ancestors), |acc, live| {
                crate::floor::stricter(acc, self.judge_one(live, op, caller, ancestors))
            })
    }

    /// Whether a filesystem mounted at `dir` holds one of the protected
    /// paths: `dir` is a protected path, lies inside a protected tree, or is
    /// a directory above one. A dataset op that changes what a mount holds
    /// (a rollback, a destroy, an unmount, a property change) is refused
    /// there for every role, as a file op on the path itself would be.
    pub fn within_mount(&self, dir: &NormPath) -> bool {
        self.entries
            .iter()
            .any(|e| e.covers(dir) || e.below(dir) || same(dir.components(), e.path.components()))
    }

    /// [`judge`](Self::judge) of `abs` alone.
    fn judge_one(
        &self,
        abs: &NormPath,
        op: Operation,
        caller: CallerKind,
        ancestors: bool,
    ) -> Option<FloorRule> {
        let rule = FloorRule::HelperIntegrity;
        let covered = self.entries.iter().any(|e| e.covers(abs));
        let above = ancestors && op.is_mutating() && self.entries.iter().any(|e| e.below(abs));
        if (covered || above) && refuses(rule, op, caller) {
            return Some(rule);
        }
        self.entries
            .iter()
            .any(|e| e.secret && e.covers(abs))
            .then_some(FloorRule::SecretName)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CallerKind::{Admin, Tenant};

    fn p(s: &str) -> NormPath {
        NormPath::parse(s).unwrap()
    }

    fn set() -> HelperFiles {
        HelperFiles::new(
            "/var/lib/hlctrl-config/nodes/h1/policy.yaml",
            None,
            Some("/opt/hl/bin/hlctrl-priv"),
        )
    }

    fn judge(path: &str, op: Operation, caller: CallerKind) -> Option<FloorRule> {
        set().judge(&p(path), op, caller, true)
    }

    const FILES: &[&str] = &[
        "/usr/local/libexec/hlctrl-priv",
        "/usr/local/libexec/hlctrl-priv.new",
        "/usr/local/libexec/hlctrl-priv.new.sig",
        "/opt/hl/bin/hlctrl-priv",
        "/opt/hl/bin/anything",
        "/etc/hlctrl/policy.yaml",
        "/etc/hlctrl/other",
        "/etc/hlctrl/allowed_signers",
        "/var/lib/hlctrl-config/nodes/h1/policy.yaml",
        "/var/lib/hlctrl-config/.git/config",
        "/var/lib/hlctrl-config.bootstrap/x",
        "/var/lib/hlctrl-priv",
        "/var/lib/hlctrl-priv/baseline/app.json",
        "/run/hlctrl-priv/locks/x",
        "/run/hlctrl-priv.sock",
        "/etc/systemd/system/hlctrl-priv.socket",
        "/etc/systemd/system/hlctrl-priv@.service",
        "/etc/systemd/system/hlctrl-priv@.service.d/10-execstart.conf",
        "/etc/tmpfiles.d/hlctrl-priv.conf",
        "/etc/sysctl.d/60-hlctrl-priv.conf",
        "/etc/ssh/sshd_config.d/50-hlctrl.conf",
        "/etc/ssh/authorized_keys.d/hlctrl",
        "/root/.config/hlctrl/registry-token",
        "/root/.config/git/credentials-hlctrl-config",
    ];

    #[test]
    fn every_mutation_of_a_protected_path_is_refused_for_every_role() {
        for path in FILES {
            for op in [Operation::Mutate, Operation::Destroy, Operation::Snapshot] {
                for caller in [Admin, Tenant] {
                    assert_eq!(
                        judge(path, op, caller),
                        Some(FloorRule::HelperIntegrity),
                        "{path} {op} {caller:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_names_are_compared_case_insensitively() {
        assert_eq!(
            judge("/ETC/HLCTRL/Policy.YAML", Operation::Mutate, Admin),
            Some(FloorRule::HelperIntegrity)
        );
    }

    #[test]
    fn an_ancestor_of_a_protected_file_is_refused_a_mutation_only() {
        for dir in [
            "/",
            "/usr",
            "/usr/local",
            "/opt/hl",
            "/etc",
            "/etc/ssh",
            "/etc/ssh/authorized_keys.d",
            "/etc/systemd/system",
            "/var",
            "/var/lib",
            "/run",
            "/root/.config",
            "/root/.config/hlctrl",
        ] {
            assert_eq!(
                judge(dir, Operation::Mutate, Admin),
                Some(FloorRule::HelperIntegrity),
                "{dir}"
            );
            assert_eq!(judge(dir, Operation::Read, Admin), None, "{dir}");
            // `dir.create` leaves an existing directory alone.
            assert_eq!(
                set().judge(&p(dir), Operation::Mutate, Admin, false),
                None,
                "{dir}"
            );
        }
    }

    #[test]
    fn a_sibling_of_a_protected_file_is_not_protected() {
        for path in [
            "/etc/hlctrlx/policy.yaml",
            "/etc/ssh/sshd_config",
            "/etc/ssh/authorized_keys.d/other",
            "/etc/ssh/sshd_config.d/10-other.conf",
            "/etc/systemd/system/other.service",
            "/usr/local/libexec-x/y",
            "/usr/local/bin/tool",
            "/var/lib/hlctrl-priv-x/y",
            "/var/lib/hlctrl/x",
            "/srv/app/compose.yaml",
        ] {
            for op in [Operation::Mutate, Operation::Read] {
                assert_eq!(judge(path, op, Admin), None, "{path}");
            }
        }
    }

    #[test]
    fn an_admin_reads_all_but_the_credentials_and_a_tenant_reads_none() {
        for path in FILES {
            let secret = path.ends_with("registry-token") || path.contains("credentials-");
            let want = if secret {
                Some(FloorRule::SecretName)
            } else {
                None
            };
            for op in [Operation::Read, Operation::Enumerate] {
                assert_eq!(judge(path, op, Admin), want, "{path}");
            }
            let want = Some(FloorRule::HelperIntegrity);
            assert_eq!(judge(path, Operation::Read, Tenant), want, "{path}");
        }
    }

    #[test]
    fn the_paths_come_from_the_codes_own_constants() {
        assert!(crate::baseline::store::BASELINE_DIR.starts_with(&format!("{STATE_DIR}/")));
        let locks = crate::lock::LockDirs::system();
        for dir in [&locks.locks, &locks.holders] {
            assert!(dir.starts_with(RUN_DIR), "{dir:?}");
        }
        assert!(SOCKET_PATH.starts_with(RUN_DIR));
        assert_eq!(
            PACKAGED_BINARY, "/usr/local/libexec/hlctrl-priv",
            "the default of packaging/systemd/hlctrl-priv@.service"
        );
    }

    /// A snapshot's copy of a protected file is that file: a credential
    /// stays write-only for an admin and every copy is refused to a tenant,
    /// whichever dataset's `.zfs` (or snapper's `.snapshots`) names it.
    #[test]
    fn a_snapshot_copy_of_a_protected_file_is_judged_as_the_file() {
        for path in [
            "/.zfs/snapshot/s/root/.config/hlctrl/registry-token",
            "/root/.zfs/snapshot/s/.config/hlctrl/registry-token",
            "/.snapshots/4/snapshot/root/.config/git/credentials-hlctrl-config",
        ] {
            assert_eq!(
                judge(path, Operation::Read, Admin),
                Some(FloorRule::SecretName),
                "{path}"
            );
            assert_eq!(
                judge(path, Operation::Read, Tenant),
                Some(FloorRule::HelperIntegrity),
                "{path}"
            );
        }
        // A copy of a readable helper file stays readable for an admin.
        assert_eq!(
            judge(
                "/.zfs/snapshot/s/etc/hlctrl/policy.yaml",
                Operation::Read,
                Admin
            ),
            None
        );
        assert_eq!(
            judge("/.zfs/snapshot/s/srv/app/x", Operation::Read, Admin),
            None
        );
    }

    #[test]
    fn a_mount_holding_a_protected_path_is_within_the_set() {
        for dir in [
            "/",
            "/var",
            "/var/lib",
            "/var/lib/hlctrl-priv",
            "/var/lib/hlctrl-priv/baseline",
            "/etc",
            "/etc/hlctrl",
            "/root",
            "/usr/local/libexec",
            "/opt/hl/bin",
        ] {
            assert!(set().within_mount(&p(dir)), "{dir}");
        }
        for dir in [
            "/srv",
            "/srv/docker",
            "/var/lib/docker",
            "/home",
            "/etc/nginx",
        ] {
            assert!(!set().within_mount(&p(dir)), "{dir}");
        }
    }

    #[test]
    fn a_tree_at_the_root_is_never_added() {
        let set = HelperFiles::new("/policy.yaml", Some("/"), Some("/hlctrl-priv"));
        assert_eq!(
            set.judge(&p("/srv/x"), Operation::Mutate, Admin, true),
            None
        );
        // The files themselves still are.
        assert_eq!(
            set.judge(&p("/policy.yaml"), Operation::Mutate, Admin, true),
            Some(FloorRule::HelperIntegrity)
        );
    }
}
