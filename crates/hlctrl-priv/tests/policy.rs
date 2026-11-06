//! Policy loading (§5.1, §5.4) against a tempdir, with the test's own uid as
//! the expected owner. The pure validation rules of §5.2 are unit-tested in
//! `policy::mod`; this file covers the I/O refusals and the end-to-end load.

#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use hlctrl_priv::fsops::accounts::AccountDb;
use hlctrl_priv::lock::LockDirs;
use hlctrl_priv::policy::load::{
    DirProblem, LoadConfig, LoadError, load, parse_policy, policy_ancestors, require_yaml_path,
};
use hlctrl_priv::policy::{FORBIDDEN_ROOTS, PolicyError};
use hlctrl_priv::server::{PolicyLoadError, PolicySource, peer_cred};
use proptest::prelude::*;

#[path = "support/require.rs"]
mod require;
#[path = "support/tmpfs.rs"]
mod tmpfs;

fn own_uid() -> u32 {
    let (a, _b) = UnixStream::pair().unwrap();
    peer_cred(&a).unwrap().uid
}

fn mkdir(path: &Path, mode: u32) {
    std::fs::DirBuilder::new().mode(mode).create(path).unwrap();
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

struct Fx {
    root: tempfile::TempDir,
    /// The lock directories (`locks/`, `holders/`), which must be on tmpfs. The
    /// policy roots cannot be: `/dev/shm`, the fallback tmpfs, lies under the
    /// forbidden `/dev`.
    lock_root: tempfile::TempDir,
    cfg: LoadConfig,
}

impl Fx {
    /// `etc/hlctrl/policy.yaml` (0600) under `etc/` (0755), a root at
    /// `srv/`, lock dirs at `run/{locks,holders}` (0700), passwd/group
    /// fixtures with uid 1000 and the test's own uid, and
    /// `protected_hardlinks` reading `1`.
    fn new() -> Option<Fx> {
        let uid = own_uid();
        if uid == 0 {
            require::skip("the test must not run as root: peer_uid cannot be 0");
            return None;
        }
        let root = tempfile::tempdir().unwrap();
        let t = root.path();
        mkdir(&t.join("etc"), 0o755);
        mkdir(&t.join("etc/hlctrl"), 0o755);
        mkdir(&t.join("srv"), 0o755);
        let lock_root = tmpfs::tmpfs_tempdir();
        mkdir(&lock_root.path().join("locks"), 0o700);
        mkdir(&lock_root.path().join("holders"), 0o700);
        std::fs::write(t.join("protected_hardlinks"), b"1\n").unwrap();
        std::fs::write(
            t.join("passwd"),
            format!("root:x:0:0:root:/root:/bin/sh\nme:x:{uid}:{uid}:::\nsvc:x:1000:1000:::\n"),
        )
        .unwrap();
        std::fs::write(t.join("group"), "root:x:0:\n").unwrap();
        let fx = Fx {
            cfg: LoadConfig {
                policy_path: t.join("etc/hlctrl/policy.yaml").to_str().unwrap().into(),
                expected_owner: uid,
                policy_dirs: vec![
                    t.join("etc/hlctrl").to_str().unwrap().into(),
                    t.join("etc").to_str().unwrap().into(),
                ],
                protected_hardlinks: Some(t.join("protected_hardlinks").to_str().unwrap().into()),
                lock_dirs: Some(LockDirs::new(
                    lock_root.path().join("locks"),
                    lock_root.path().join("holders"),
                )),
                accounts: AccountDb::new(
                    t.join("passwd").to_str().unwrap().to_string(),
                    t.join("group").to_str().unwrap().to_string(),
                ),
            },
            root,
            lock_root,
        };
        fx.write_policy(&fx.good_policy());
        Some(fx)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.path().join(rel)
    }

    /// A path under the lock directories' tmpfs parent.
    fn lock_path(&self, rel: &str) -> PathBuf {
        self.lock_root.path().join(rel)
    }

    fn good_policy(&self) -> String {
        format!(
            "version: 1\npeer_uid: 1000\nroots:\n  srv:\n    path: \"{}\"\n    projects: true\nfs:\n  allow_paths:\n    - \"{}/**\"\n",
            self.path("srv").display(),
            self.path("srv").display(),
        )
    }

    fn write_policy(&self, text: &str) {
        let p = self.path("etc/hlctrl/policy.yaml");
        std::fs::write(&p, text).unwrap();
        chmod(&p, 0o600);
    }

    fn load(&self) -> Result<(), LoadError> {
        load(&self.cfg).map(drop)
    }
}

/// Whether the temp directory is on tmpfs, which the lock check needs.
fn on_tmpfs(fx: &Fx) -> bool {
    match fx.cfg.lock_dirs.as_ref().unwrap().check() {
        Ok(()) => true,
        Err(e) => {
            require::skip(format!("{e}; set TMPDIR to a tmpfs"));
            false
        }
    }
}

// ---------------------------------------------------------------------------
// The good path
// ---------------------------------------------------------------------------

#[test]
fn a_valid_layout_loads_with_the_file_digest_and_open_roots() {
    let Some(fx) = Fx::new() else { return };
    if !on_tmpfs(&fx) {
        return;
    }
    let loaded = load(&fx.cfg).unwrap();
    assert_eq!(loaded.policy.peer_uid(), 1000);
    let expected = format!(
        "sha256:{}",
        hlctrl_priv::proto::stream::Sha256Hex::of(fx.good_policy().as_bytes())
    );
    assert_eq!(loaded.digest, expected);
    assert_eq!(loaded.roots.iter().count(), 1);
    assert_eq!(loaded.peer_policy().peer_uid, 1000);
    assert_eq!(loaded.peer_policy().digest, expected);
    // A 0640 policy file is fine: only group/other write bits are refused.
    chmod(&fx.path("etc/hlctrl/policy.yaml"), 0o640);
    assert!(fx.load().is_ok());
}

#[test]
fn production_config_points_at_the_system_paths() {
    let p = LoadConfig::production();
    assert_eq!(p.policy_path, "/etc/hlctrl/policy.yaml");
    assert_eq!(p.expected_owner, 0);
    assert_eq!(p.policy_dirs, ["/etc/hlctrl", "/etc"]);
    assert_eq!(
        p.protected_hardlinks.as_deref(),
        Some("/proc/sys/fs/protected_hardlinks")
    );
    assert_eq!(p.lock_dirs, Some(LockDirs::system()));
}

// ---------------------------------------------------------------------------
// HLCTRL_POLICY_PATH
// ---------------------------------------------------------------------------

#[test]
fn an_unset_policy_path_variable_keeps_the_production_layout() {
    assert_eq!(
        LoadConfig::from_env_value(None).unwrap(),
        LoadConfig::production()
    );
}

#[test]
fn a_policy_path_override_guards_every_ancestor_up_to_the_root() {
    let p = LoadConfig::from_env_value(Some(OsStr::new(
        "/var/lib/hlctrl-config/nodes/charlie/policy.yaml",
    )))
    .unwrap();
    assert_eq!(
        p.policy_path,
        "/var/lib/hlctrl-config/nodes/charlie/policy.yaml"
    );
    assert_eq!(
        p.policy_dirs,
        [
            "/var/lib/hlctrl-config/nodes/charlie",
            "/var/lib/hlctrl-config/nodes",
            "/var/lib/hlctrl-config",
            "/var/lib",
            "/var",
            "/",
        ]
    );
    let rest = LoadConfig {
        policy_path: p.policy_path.clone(),
        policy_dirs: p.policy_dirs.clone(),
        ..LoadConfig::production()
    };
    assert_eq!(p, rest, "only the path and its directories move");
    assert_eq!(policy_ancestors("/policy.yaml").unwrap(), ["/"]);
}

#[test]
fn a_policy_path_override_must_be_absolute_and_normalized() {
    for bad in [
        "",
        "policy.yaml",
        "etc/hlctrl/policy.yaml",
        "./policy.yaml",
        "/",
        "/etc/hlctrl/",
        "/etc//hlctrl/policy.yaml",
        "/etc/./hlctrl/policy.yaml",
        "/etc/../etc/hlctrl/policy.yaml",
    ] {
        assert!(
            matches!(
                LoadConfig::from_env_value(Some(OsStr::new(bad))),
                Err(LoadError::PolicyPath { .. })
            ),
            "{bad:?}"
        );
    }
    let not_utf8 = OsStr::from_bytes(b"/etc/\xff/policy.yaml");
    assert!(matches!(
        LoadConfig::from_env_value(Some(not_utf8)),
        Err(LoadError::PolicyPath { .. })
    ));
}

impl Fx {
    /// The fixture's policy moved to `var/lib/state/config/nodes/n/policy.yaml`
    /// with [`LoadConfig::with_policy_path`]: every ancestor is guarded,
    /// including those above the tempdir.
    fn moved(&self) -> LoadConfig {
        let dir = self.path("var/lib/state/config/nodes/n");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&dir)
            .unwrap();
        let file = dir.join("policy.yaml");
        std::fs::write(&file, self.good_policy()).unwrap();
        chmod(&file, 0o644);
        self.cfg
            .clone()
            .with_policy_path(file.to_str().unwrap())
            .unwrap()
    }

    /// `cfg` with the guarded directories cut to those inside the tempdir,
    /// which the test's uid owns.
    fn inside_tempdir(&self, mut cfg: LoadConfig) -> LoadConfig {
        let top = self.root.path().to_str().unwrap();
        cfg.policy_dirs
            .retain(|d| d.as_str() == top || d.starts_with(&format!("{top}/")));
        cfg
    }
}

#[test]
fn an_overridden_policy_path_is_read_and_its_ancestors_checked() {
    let Some(fx) = Fx::new() else { return };
    let cfg = fx.moved();
    // Every directory up to the tempdir passes; one above it (at the latest
    // `/`, owned by root) is refused, so the chain reaches past the tempdir.
    let e = load(&cfg).unwrap_err();
    assert!(
        matches!(
            &e,
            LoadError::PolicyDir { path, reason: DirProblem::WrongOwner { .. } | DirProblem::Writable { .. } }
                if fx.root.path().starts_with(path) && Path::new(path) != fx.root.path()
        ),
        "{e}"
    );
    // The file read is the moved one: the default location is gone.
    std::fs::remove_file(fx.path("etc/hlctrl/policy.yaml")).unwrap();
    if !on_tmpfs(&fx) {
        return;
    }
    let loaded = load(&fx.inside_tempdir(cfg)).unwrap();
    assert_eq!(loaded.policy.peer_uid(), 1000);
}

#[test]
fn a_group_writable_ancestor_of_an_overridden_policy_path_is_refused() {
    let Some(fx) = Fx::new() else { return };
    let cfg = fx.moved();
    chmod(&fx.path("var/lib"), 0o775);
    let e = load(&cfg).unwrap_err();
    let expected = fx.path("var/lib").to_str().unwrap().to_string();
    assert!(
        matches!(
            &e,
            LoadError::PolicyDir { path, reason: DirProblem::Writable { mode: 0o775 } }
                if *path == expected
        ),
        "{e}"
    );
}

#[test]
fn a_root_containing_the_policy_file_is_refused() {
    let Some(fx) = Fx::new() else { return };
    if !on_tmpfs(&fx) {
        return;
    }
    let cfg = fx.inside_tempdir(fx.moved());
    let var = fx.path("var");
    let text = format!(
        "version: 1\npeer_uid: 1000\nroots:\n  var:\n    path: \"{}\"\n",
        var.display()
    );
    let file = fx.path("var/lib/state/config/nodes/n/policy.yaml");
    std::fs::write(&file, text).unwrap();
    let e = load(&cfg).unwrap_err();
    assert!(
        matches!(&e, LoadError::RootReachesPolicy { name, .. } if name.as_str() == "var"),
        "{e}"
    );
    // A root beside the clone is fine as far as this check goes.
    std::fs::write(&file, fx.good_policy()).unwrap();
    assert!(!matches!(
        load(&cfg),
        Err(LoadError::RootReachesPolicy { .. })
    ));
}

// ---------------------------------------------------------------------------
// §5.4 refusals
// ---------------------------------------------------------------------------

#[test]
fn policy_file_must_be_a_regular_owned_unwritable_file() {
    let Some(fx) = Fx::new() else { return };
    let p = fx.path("etc/hlctrl/policy.yaml");

    chmod(&p, 0o620);
    assert!(matches!(
        fx.load(),
        Err(LoadError::PolicyMode { mode: 0o620, .. })
    ));
    chmod(&p, 0o602);
    assert!(matches!(
        fx.load(),
        Err(LoadError::PolicyMode { mode: 0o602, .. })
    ));
    chmod(&p, 0o600);

    std::fs::remove_file(&p).unwrap();
    assert!(matches!(fx.load(), Err(LoadError::PolicyFile { .. })));
    std::fs::write(fx.path("real.yaml"), fx.good_policy()).unwrap();
    std::os::unix::fs::symlink(fx.path("real.yaml"), &p).unwrap();
    let e = fx.load().unwrap_err();
    assert!(
        matches!(
            e,
            LoadError::PolicyFile {
                source: hlctrl_priv::fsops::FsOpError::Symlink,
                ..
            }
        ),
        "{e}"
    );
    std::fs::remove_file(&p).unwrap();
    mkdir(&p, 0o700);
    assert!(matches!(fx.load(), Err(LoadError::PolicyFile { .. })));
    std::fs::remove_dir(&p).unwrap();

    let big = format!("{}# {}\n", fx.good_policy(), "x".repeat(1024 * 1024));
    fx.write_policy(&big);
    let e = fx.load().unwrap_err();
    assert!(
        matches!(
            e,
            LoadError::PolicyFile {
                source: hlctrl_priv::fsops::FsOpError::TooLarge { .. },
                ..
            }
        ),
        "{e}"
    );
}

#[test]
fn policy_directories_must_be_owned_and_unwritable_and_not_symlinks() {
    let Some(fx) = Fx::new() else { return };
    chmod(&fx.path("etc"), 0o775);
    let e = fx.load().unwrap_err();
    assert!(
        matches!(
            e,
            LoadError::PolicyDir {
                reason: DirProblem::Writable { mode: 0o775 },
                ..
            }
        ),
        "{e}"
    );
    chmod(&fx.path("etc"), 0o755);

    let mut cfg = fx.cfg.clone();
    cfg.expected_owner = own_uid() + 1;
    // The file is checked first, so the owner mismatch lands there.
    assert!(matches!(load(&cfg), Err(LoadError::PolicyOwner { .. })));

    // A symlinked directory in the list is refused even when its target is fine.
    std::os::unix::fs::symlink(fx.path("etc"), fx.path("etc-link")).unwrap();
    let mut cfg = fx.cfg.clone();
    cfg.policy_dirs
        .push(fx.path("etc-link").to_str().unwrap().into());
    let e = load(&cfg).unwrap_err();
    assert!(
        matches!(
            e,
            LoadError::PolicyDir {
                reason: DirProblem::Symlink,
                ..
            }
        ),
        "{e}"
    );

    let mut cfg = fx.cfg.clone();
    cfg.policy_dirs
        .push(fx.path("nope").to_str().unwrap().into());
    let e = load(&cfg).unwrap_err();
    assert!(
        matches!(
            e,
            LoadError::PolicyDir {
                reason: DirProblem::Missing,
                ..
            }
        ),
        "{e}"
    );
}

#[test]
fn protected_hardlinks_must_read_one() {
    let Some(fx) = Fx::new() else { return };
    for bad in ["0\n", "1 \n", "\n", "11\n"] {
        std::fs::write(fx.path("protected_hardlinks"), bad).unwrap();
        let e = fx.load().unwrap_err();
        assert!(
            matches!(e, LoadError::ProtectedHardlinks { .. }),
            "{bad:?}: {e}"
        );
    }
    // The value is one line ending, not trimmed: `1` without a newline is 1.
    std::fs::write(fx.path("protected_hardlinks"), "1").unwrap();
    assert!(!matches!(
        fx.load(),
        Err(LoadError::ProtectedHardlinks { .. })
    ));
    std::fs::remove_file(fx.path("protected_hardlinks")).unwrap();
    assert!(matches!(
        fx.load(),
        Err(LoadError::ProtectedHardlinksRead { .. })
    ));
}

#[test]
fn runtime_directories_must_be_0700_owned_and_on_tmpfs() {
    let Some(fx) = Fx::new() else { return };
    chmod(&fx.lock_path("holders"), 0o750);
    let e = fx.load().unwrap_err();
    assert!(
        matches!(
            e,
            LoadError::RuntimeDir {
                reason: DirProblem::NotMode0700 { mode: 0o750 },
                ..
            }
        ),
        "{e}"
    );
    chmod(&fx.lock_path("holders"), 0o700);
    std::fs::remove_dir(fx.lock_path("locks")).unwrap();
    let e = fx.load().unwrap_err();
    assert!(
        matches!(
            e,
            LoadError::RuntimeDir {
                reason: DirProblem::Missing,
                ..
            }
        ),
        "{e}"
    );
    mkdir(&fx.lock_path("real-locks"), 0o700);
    std::os::unix::fs::symlink(fx.lock_path("real-locks"), fx.lock_path("locks")).unwrap();
    let e = fx.load().unwrap_err();
    assert!(
        matches!(
            e,
            LoadError::RuntimeDir {
                reason: DirProblem::Symlink,
                ..
            }
        ),
        "{e}"
    );

    // Skipping the check entirely is explicit.
    let mut cfg = fx.cfg.clone();
    cfg.lock_dirs = None;
    assert!(load(&cfg).is_ok());
}

#[test]
fn the_policy_text_is_validated_after_the_filesystem_checks() {
    let Some(fx) = Fx::new() else { return };
    if !on_tmpfs(&fx) {
        return;
    }
    fx.write_policy("version: 1\npeer_uid: 1000\nextra: 1\n");
    assert!(matches!(fx.load(), Err(LoadError::Parse { .. })));
    fx.write_policy("version: 1\npeer_uid: [\n");
    assert!(matches!(fx.load(), Err(LoadError::Parse { .. })));
    // Bytes that are not UTF-8 are refused before they are parsed.
    std::fs::write(
        fx.path("etc/hlctrl/policy.yaml"),
        b"version: 1\npeer_uid: 1000 # \xff\n",
    )
    .unwrap();
    assert!(matches!(fx.load(), Err(LoadError::Parse { .. })));

    fx.write_policy("version: 2\npeer_uid: 1000\n");
    assert!(matches!(
        fx.load(),
        Err(LoadError::Policy {
            source: PolicyError::Version { found: 2 }
        })
    ));
    fx.write_policy("version: 1\npeer_uid: 0\n");
    assert!(matches!(
        fx.load(),
        Err(LoadError::Policy {
            source: PolicyError::PeerUidZero
        })
    ));
    fx.write_policy("version: 1\npeer_uid: 4242\n");
    assert!(matches!(
        fx.load(),
        Err(LoadError::PeerUidUnknown { uid: 4242 })
    ));
    fx.write_policy(&format!("version: 1\npeer_uid: {}\n", own_uid()));
    assert!(
        fx.load().is_ok(),
        "an existing peer_uid with no roots loads"
    );

    fx.write_policy("version: 1\npeer_uid: 1000\nroots:\n  etc:\n    path: /etc/hlctrl\n");
    assert!(matches!(
        fx.load(),
        Err(LoadError::Policy {
            source: PolicyError::RootForbidden { .. }
        })
    ));

    fx.write_policy(&format!(
        "version: 1\npeer_uid: {}\nsnapshots:\n  pre_ttl: never\n",
        own_uid()
    ));
    assert!(matches!(
        fx.load(),
        Err(LoadError::Policy {
            source: PolicyError::PreTtl { .. }
        })
    ));
    fx.write_policy(&format!(
        "version: 1\npeer_uid: {}\nsnapshots:\n  pre_ttl: 7d\n  ttl: 7d\n",
        own_uid()
    ));
    assert!(matches!(fx.load(), Err(LoadError::Parse { .. })));
}

#[test]
fn every_root_must_open_as_a_directory_without_symlinks() {
    let Some(fx) = Fx::new() else { return };
    if !on_tmpfs(&fx) {
        return;
    }
    let policy = |path: &Path| {
        format!(
            "version: 1\npeer_uid: 1000\nroots:\n  r:\n    path: \"{}\"\n",
            path.display()
        )
    };
    fx.write_policy(&policy(&fx.path("missing")));
    let e = fx.load().unwrap_err();
    assert!(
        matches!(
            e,
            LoadError::Root {
                source: hlctrl_priv::fsops::FsOpError::NotFound { .. },
                ..
            }
        ),
        "{e}"
    );

    std::os::unix::fs::symlink(fx.path("srv"), fx.path("srv-link")).unwrap();
    fx.write_policy(&policy(&fx.path("srv-link")));
    let e = fx.load().unwrap_err();
    assert!(
        matches!(
            e,
            LoadError::Root {
                source: hlctrl_priv::fsops::FsOpError::Symlink,
                ..
            }
        ),
        "{e}"
    );
    fx.write_policy(&policy(&fx.path("srv-link/sub")));
    let e = fx.load().unwrap_err();
    assert!(
        matches!(
            e,
            LoadError::Root {
                source: hlctrl_priv::fsops::FsOpError::Symlink,
                ..
            }
        ),
        "{e}"
    );

    std::fs::write(fx.path("file"), b"").unwrap();
    fx.write_policy(&policy(&fx.path("file")));
    let e = fx.load().unwrap_err();
    assert!(matches!(e, LoadError::Root { .. }), "{e}");
}

#[test]
fn a_failed_load_refuses_every_connection_with_its_cause() {
    let Some(fx) = Fx::new() else { return };
    fx.write_policy("version: 7\npeer_uid: 1000\n");
    let e = fx.load().unwrap_err();
    let src = hlctrl_priv::policy::load::FailedPolicySource(e.clone());
    match src.load() {
        Err(PolicyLoadError::Invalid(inner)) => assert_eq!(inner.to_string(), e.to_string()),
        _ => panic!("expected PolicyLoadError::Invalid"),
    }
}

// ---------------------------------------------------------------------------
// Pure parsing, property-checked
// ---------------------------------------------------------------------------

fn component() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9_.-]{0,12}"
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    /// No path at, under or above a forbidden root is accepted as a root,
    /// whatever follows it.
    #[test]
    fn forbidden_roots_are_refused_at_any_depth(
        base in prop::sample::select(FORBIDDEN_ROOTS),
        tail in prop::collection::vec(component(), 0..3),
    ) {
        let mut path = base.to_string();
        for c in &tail {
            path.push('/');
            path.push_str(c);
        }
        let yaml = format!("version: 1\npeer_uid: 1000\nroots:\n  r:\n    path: \"{path}\"\n");
        prop_assert!(matches!(
            parse_policy(&yaml),
            Err(LoadError::Policy { source: PolicyError::RootForbidden { .. } })
        ), "{path}");
        let yaml = "version: 1\npeer_uid: 1000\nroots:\n  r:\n    path: /\n";
        prop_assert!(matches!(
            parse_policy(yaml),
            Err(LoadError::Policy { source: PolicyError::RootForbidden { .. } })
        ), "/ is refused");
    }

    /// Two roots where one contains the other are refused, in either order.
    #[test]
    fn overlapping_roots_are_refused(
        a in component(),
        b in component(),
    ) {
        let yaml = format!(
            "version: 1\npeer_uid: 1000\nroots:\n  x:\n    path: \"/srv/{a}\"\n  y:\n    path: \"/srv/{a}/{b}\"\n"
        );
        prop_assert!(matches!(
            parse_policy(&yaml),
            Err(LoadError::Policy { source: PolicyError::RootsOverlap { .. } })
        ), "{yaml}");
        let yaml = format!(
            "version: 1\npeer_uid: 1000\nroots:\n  x:\n    path: \"/srv/{a}\"\n  y:\n    path: \"/srv/{a}\"\n"
        );
        prop_assert!(matches!(
            parse_policy(&yaml),
            Err(LoadError::Policy { source: PolicyError::RootsOverlap { .. } })
        ), "{yaml}");
        // Siblings are fine.
        let yaml = format!(
            "version: 1\npeer_uid: 1000\nroots:\n  x:\n    path: \"/srv/{a}\"\n  y:\n    path: \"/srv/{a}-sibling\"\n"
        );
        prop_assert!(parse_policy(&yaml).is_ok(), "{yaml}");
    }

    /// An allow rule outside every root is refused; one under a root is not.
    #[test]
    fn allow_paths_must_lie_under_a_root(
        a in component(),
        b in component(),
    ) {
        let yaml = format!(
            "version: 1\npeer_uid: 1000\nroots:\n  x:\n    path: \"/srv/{a}\"\nfs:\n  allow_paths: [\"/srv/{a}/{b}/**\"]\n"
        );
        prop_assert!(parse_policy(&yaml).is_ok(), "{yaml}");
        let yaml = format!(
            "version: 1\npeer_uid: 1000\nroots:\n  x:\n    path: \"/srv/{a}\"\nfs:\n  allow_paths: [\"/opt/{b}/**\"]\n"
        );
        prop_assert!(matches!(
            parse_policy(&yaml),
            Err(LoadError::Policy { source: PolicyError::AllowPathOutsideRoots { .. } })
        ), "{yaml}");
    }

    /// Unknown keys in the `fs` and `bind` sections are a parse error, never
    /// ignored (the top level and `roots` are `unknown_yaml_fields_are_refused`).
    #[test]
    fn unknown_section_fields_are_refused(key in "[a-z_]{1,14}") {
        prop_assume!(!["allow_paths", "block_paths", "allow_datasets", "block_datasets", "redact"].contains(&key.as_str()));
        let yaml = format!("version: 1\npeer_uid: 1000\nfs:\n  {key}: 1\n");
        prop_assert!(matches!(parse_policy(&yaml), Err(LoadError::Parse { .. })), "{yaml}");
        prop_assume!(!["allow", "global_profiles", "profiles", "grants", "classes", "write_proxies"].contains(&key.as_str()));
        let yaml = format!("version: 1\npeer_uid: 1000\nbind:\n  {key}: 1\n");
        prop_assert!(matches!(parse_policy(&yaml), Err(LoadError::Parse { .. })), "{yaml}");
    }
}

// ---------------------------------------------------------------------------
// The file format: YAML only, read from the configured path as given
// ---------------------------------------------------------------------------

impl Fx {
    fn write_named(&self, rel: &str, text: &str) {
        let p = self.path(rel);
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, text).unwrap();
        chmod(&p, 0o600);
    }
}

fn sha(text: &str) -> String {
    format!(
        "sha256:{}",
        hlctrl_priv::proto::stream::Sha256Hex::of(text.as_bytes())
    )
}

#[test]
fn only_the_configured_yaml_file_is_loaded() {
    let Some(fx) = Fx::new() else { return };
    if !on_tmpfs(&fx) {
        return;
    }
    let yaml_path = fx.path("etc/hlctrl/policy.yaml");
    let toml_path = fx.path("etc/hlctrl/policy.toml");
    let l = load(&fx.cfg).unwrap();
    assert_eq!(l.path, yaml_path.to_str().unwrap());
    assert_eq!(l.digest, sha(&fx.good_policy()));
    // A policy.toml beside it is never read, whatever it holds.
    fx.write_named("etc/hlctrl/policy.toml", "not a policy [");
    let l = load(&fx.cfg).unwrap();
    assert_eq!(l.path, yaml_path.to_str().unwrap());
    // Nor in place of a missing policy.yaml: the error names the .yaml file.
    fx.write_named("etc/hlctrl/policy.toml", &fx.good_policy());
    std::fs::remove_file(&yaml_path).unwrap();
    let e = fx.load().unwrap_err();
    assert!(
        matches!(
            &e,
            LoadError::PolicyFile {
                path,
                source: hlctrl_priv::fsops::FsOpError::NotFound { .. }
            } if path == yaml_path.to_str().unwrap()
        ),
        "{e}"
    );
    // A YAML file that exists and fails is refused.
    fx.write_policy("version: 1\npeer_uid: 1000\nextra: 1\n");
    assert!(matches!(fx.load(), Err(LoadError::Parse { .. })));
    // A symlink at the configured path is refused, even to a good file.
    std::fs::remove_file(&yaml_path).unwrap();
    std::os::unix::fs::symlink(&toml_path, &yaml_path).unwrap();
    let e = fx.load().unwrap_err();
    assert!(
        matches!(
            &e,
            LoadError::PolicyFile {
                path,
                source: hlctrl_priv::fsops::FsOpError::Symlink
            } if path == yaml_path.to_str().unwrap()
        ),
        "{e}"
    );
}

#[test]
fn a_toml_policy_path_is_refused_at_load() {
    let Some(fx) = Fx::new() else { return };
    // The .toml file exists and holds a valid policy; its name alone refuses
    // it, before it is opened.
    fx.write_named("etc/hlctrl/policy.toml", &fx.good_policy());
    let toml_path = fx.path("etc/hlctrl/policy.toml");
    let mut cfg = fx.cfg.clone();
    cfg.policy_path = toml_path.to_str().unwrap().into();
    let e = load(&cfg).unwrap_err();
    assert_eq!(
        e,
        LoadError::NotYaml {
            path: toml_path.to_str().unwrap().into()
        }
    );
    assert_eq!(
        e.to_string(),
        format!(
            "node policies are YAML: {} must end in .yaml or .yml",
            toml_path.display()
        )
    );
    // HLCTRL_POLICY_PATH naming a .toml file is refused the same way.
    let e = LoadConfig::from_env_value(Some(OsStr::new("/etc/hlctrl/policy.toml"))).unwrap_err();
    assert_eq!(
        e.to_string(),
        "node policies are YAML: /etc/hlctrl/policy.toml must end in .yaml or .yml"
    );
}

#[test]
fn a_yaml_anchor_or_alias_fails_the_load_with_its_position() {
    let Some(fx) = Fx::new() else { return };
    if !on_tmpfs(&fx) {
        return;
    }
    fx.write_policy(&format!("{}x: *srv\n", fx.good_policy()));
    let e = fx.load().unwrap_err();
    assert!(
        matches!(e, LoadError::Anchor { at } if at.line == 10 && at.mark == '*'),
        "{e}"
    );
    assert!(e.to_string().contains("line 10, column 4"), "{e}");
}

#[test]
fn only_yaml_file_names_are_policy_paths() {
    for good in [
        "/etc/hlctrl/policy.yaml",
        "/n/node.yml",
        "/n/policy.yml",
        "/n/a.b.yaml",
    ] {
        assert_eq!(require_yaml_path(good), Ok(()), "{good}");
    }
    for bad in [
        "/etc/hlctrl/policy.toml",
        "/n/a.toml",
        "/n/policy",
        "/n/policy.json",
        "/n/.yaml",
        "/n/policy.YAML",
        "/n/policy.yaml.toml",
        "/n/policy.yaml/",
    ] {
        assert_eq!(
            require_yaml_path(bad),
            Err(LoadError::NotYaml { path: bad.into() }),
            "{bad}"
        );
    }
    // HLCTRL_POLICY_PATH must name a YAML file.
    assert!(matches!(
        LoadConfig::from_env_value(Some(OsStr::new("/etc/hlctrl/policy.json"))),
        Err(LoadError::NotYaml { .. })
    ));
    assert!(LoadConfig::from_env_value(Some(OsStr::new("/etc/hlctrl/policy.yaml"))).is_ok());
}

/// Every section of the schema is read from YAML.
#[test]
fn a_policy_using_every_section_parses() {
    let yaml = r#"
version: 1
peer_uid: 1000
exec_into_privileged: false
roots:
  srv:
    path: /srv
    projects: true
  data:
    path: /data
fs:
  allow_paths: ["/srv/**", "/data/**"]
  block_paths:
    - "/srv/**/secrets/**"
  allow_datasets: [tank/srv]
  block_datasets: [tank/srv/keep]
bind:
  classes: [gpu]
  allow: [/data/media]
  profiles:
    backup-src:
      sources: [/srv, /data]
      read_only: true
      contains_secrets: true
  grants:
    backup/restic: [backup-src]
snapshots:
  pre_ttl: 30d
"#;
    let y = parse_policy(yaml).unwrap();
    assert_eq!(y.peer_uid(), 1000);
    assert_eq!(y.pre_snapshot_ttl().as_str(), "30d");
    let file = y.file();
    assert_eq!(file.roots.len(), 2);
    assert_eq!(file.fs.block_paths, ["/srv/**/secrets/**"]);
    assert_eq!(file.fs.block_datasets, ["tank/srv/keep"]);
    assert_eq!(file.bind.classes, ["gpu"]);
    assert_eq!(file.bind.profiles.len(), 1);
    assert_eq!(file.bind.grants.len(), 1);
}

/// The repository's YAML policies parse.
#[test]
fn the_repository_yaml_policies_parse() {
    for (name, text) in [
        (
            "packaging/policy.example.yaml",
            include_str!("../../../packaging/policy.example.yaml"),
        ),
        (
            "integration/helper/policy.yaml",
            include_str!("../../../integration/helper/policy.yaml"),
        ),
    ] {
        parse_policy(text).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

/// A compose grant's `group_add` takes a numeric gid quoted or as a YAML
/// integer, and its `devices` exact CDI names.
#[test]
fn compose_grant_devices_and_numeric_groups_in_yaml() {
    let yaml = |grant: &str| {
        format!("version: 1\npeer_uid: 1000\ncompose:\n  grants:\n    box/app:\n      {grant}\n")
    };
    for grant in ["group_add: [video, \"44\"]", "group_add: [video, 44]"] {
        let p = parse_policy(&yaml(grant)).unwrap_or_else(|e| panic!("{grant}: {e}"));
        let g = p
            .compose()
            .grant(
                &hlctrl_priv::proto::types::ProjectName::parse("box").unwrap(),
                &hlctrl_priv::proto::types::ServiceName::parse("app").unwrap(),
            )
            .unwrap();
        assert_eq!(g.group_add, ["video", "44"], "{grant}");
    }
    let p = parse_policy(&yaml(
        "devices: [nvidia.com/gpu=0, \"vendor.example/class=a:1\"]",
    ))
    .unwrap();
    let g = p
        .compose()
        .grant(
            &hlctrl_priv::proto::types::ProjectName::parse("box").unwrap(),
            &hlctrl_priv::proto::types::ServiceName::parse("app").unwrap(),
        )
        .unwrap();
    assert_eq!(g.devices, ["nvidia.com/gpu=0", "vendor.example/class=a:1"]);
    // A negative id fails the group grammar; a nested list is no entry.
    assert!(matches!(
        parse_policy(&yaml("group_add: [-1]")),
        Err(LoadError::Policy {
            source: PolicyError::ComposeGrant { .. }
        })
    ));
    assert!(matches!(
        parse_policy(&yaml("group_add: [[x]]")),
        Err(LoadError::Parse { .. })
    ));
}

#[test]
fn yaml_that_is_not_one_policy_mapping_is_refused() {
    for bad in [
        // Two documents.
        "version: 1\npeer_uid: 1000\n---\nversion: 1\npeer_uid: 1000\n",
        // A duplicate key, at the top and inside a map.
        "version: 1\npeer_uid: 1000\npeer_uid: 1001\n",
        "version: 1\npeer_uid: 1000\nroots:\n  a:\n    path: /srv/a\n  a:\n    path: /srv/b\n",
        // Keys that differ only in scalar type are one key.
        "version: 1\npeer_uid: 1000\nbind: {grants: {true: [], \"true\": []}}\n",
        // A quoted number is a string.
        "version: \"1\"\npeer_uid: 1000\n",
        // Not a mapping.
        "- version: 1\n",
        "",
    ] {
        assert!(
            matches!(parse_policy(bad), Err(LoadError::Parse { .. })),
            "{bad:?}: {:?}",
            parse_policy(bad).map(|_| ())
        );
    }
    // A merge key needs an alias, which is refused before parsing.
    assert!(matches!(
        parse_policy("base: &b {x: 1}\nversion: 1\npeer_uid: 1000\n<<: *b\n"),
        Err(LoadError::Anchor { .. })
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    /// Unknown keys anywhere in YAML are a parse error, never ignored.
    #[test]
    fn unknown_yaml_fields_are_refused(key in "[a-z_]{1,10}") {
        prop_assume!(!["version", "peer_uid", "exec_into_privileged", "roots", "fs", "bind"].contains(&key.as_str()));
        let yaml = format!("version: 1\npeer_uid: 1000\n{key}: 1\n");
        prop_assert!(matches!(parse_policy(&yaml), Err(LoadError::Parse { .. })), "{yaml}");
        prop_assume!(!["path", "projects"].contains(&key.as_str()));
        let yaml = format!("version: 1\npeer_uid: 1000\nroots:\n  r:\n    path: /srv/x\n    {key}: 1\n");
        prop_assert!(matches!(parse_policy(&yaml), Err(LoadError::Parse { .. })), "{yaml}");
    }
}
