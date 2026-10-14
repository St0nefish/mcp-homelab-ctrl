#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures: a temp origin and clone built with plain paths"
)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::*;
use crate::exec::testing::git_fixture;
use crate::fsops::accounts::AccountDb;
use crate::policy::load::check;
use crate::proto::ops::Platform;
use crate::proto::stream::Sha256Hex;

const GIT: &str = "/usr/bin/git";
const NODE: &str = "config/nodes/node1/policy.toml";
const GOOD: &str = "version = 1\npeer_uid = 990\n\n[roots.srv]\npath = \"/srv\"\nprojects = true\n\n[fs]\nallow_paths = [\"/srv/**\"]\n";
const GOOD2: &str = "version = 1\npeer_uid = 991\n\n[roots.srv]\npath = \"/srv\"\nprojects = true\n\n[fs]\nallow_paths = [\"/srv/**\"]\n";
const BAD: &str = "version = 1\npeer_uid = 0\n";

fn own_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn git(dir: &Path, args: &[&str]) {
    git_fixture(GIT, dir, args);
}

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A bare origin, a seed work tree that pushes to it, and a depth-1 clone
/// the op syncs, all under one tempdir, with modes the checks accept.
struct Fx {
    dir: tempfile::TempDir,
}

impl Fx {
    fn new() -> Option<Self> {
        if fixed::lstat(GIT).is_err() {
            eprintln!("skipping: no {GIT}");
            return None;
        }
        let dir = tempfile::tempdir().unwrap();
        let fx = Fx { dir };
        git(fx.dir.path(), &["init", "--quiet", "--bare", "origin.git"]);
        git(fx.dir.path(), &["init", "--quiet", "seed"]);
        fx.commit(GOOD);
        git(
            fx.dir.path(),
            &["clone", "--quiet", "--depth", "1", &fx.url(), "clone"],
        );
        for d in ["clone", "clone/.git"] {
            chmod(&fx.path(d), 0o755);
        }
        chmod(&fx.path("clone/.git/config"), 0o644);
        chmod(&fx.path(&format!("clone/{NODE}")), 0o644);
        std::fs::write(fx.path("creds"), b"").unwrap();
        chmod(&fx.path("creds"), 0o600);
        Some(fx)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join(rel)
    }

    fn url(&self) -> String {
        format!("file://{}", self.path("origin.git").display())
    }

    /// Commit `policy` as the node's file in the seed and push it.
    fn commit(&self, policy: &str) {
        let seed = self.path("seed");
        std::fs::create_dir_all(seed.join("config/nodes/node1")).unwrap();
        std::fs::write(seed.join(NODE), policy).unwrap();
        git(&seed, &["add", "."]);
        git(&seed, &["commit", "--quiet", "-m", "policy"]);
        git(
            &seed,
            &["push", "--quiet", &self.url(), "HEAD:refs/heads/master"],
        );
    }

    fn policy_path(&self) -> String {
        self.path(&format!("clone/{NODE}"))
            .to_str()
            .unwrap()
            .to_string()
    }

    fn config(&self) -> SyncConfig {
        self.config_at(self.policy_path())
    }

    fn config_at(&self, policy_path: String) -> SyncConfig {
        let mut load = LoadConfig::production();
        load.policy_path = policy_path;
        load.expected_owner = own_uid();
        load.accounts = AccountDb::new("/nonexistent/passwd", "/nonexistent/group");
        SyncConfig {
            load,
            check: CheckOpts {
                skip_owner: false,
                skip_host: true,
            },
            credentials: self.path("creds").to_str().unwrap().to_string(),
            programs: Arc::new(Programs::for_tests(
                Platform::Debian,
                &[(Program::Git, GIT)],
            )),
        }
    }

    fn on_disk(&self) -> String {
        std::fs::read_to_string(self.policy_path()).unwrap()
    }
}

fn digest(text: &str) -> String {
    format!("sha256:{}", Sha256Hex::of(text.as_bytes()))
}

#[test]
fn a_sync_brings_the_new_policy_and_returns_its_digest() {
    let Some(fx) = Fx::new() else { return };
    let cfg = fx.config();
    // Up to date already: the current file's digest.
    assert_eq!(sync(&cfg).unwrap().digest, digest(GOOD));
    fx.commit(GOOD2);
    let r = sync(&cfg).unwrap();
    assert_eq!(r.digest, digest(GOOD2));
    assert_eq!(fx.on_disk(), GOOD2);
    // The credentials never land in the clone's configuration.
    let config = std::fs::read_to_string(fx.path("clone/.git/config")).unwrap();
    assert!(!config.contains("credential"), "{config}");
}

/// The node's clone as the Ansible role makes it: shallow, blob-less and
/// sparse, holding only the node's own directory. The reset fetches the new
/// blob lazily, with the same credentials.
#[test]
fn a_sparse_partial_clone_syncs_too() {
    let Some(fx) = Fx::new() else { return };
    git(
        &fx.path("origin.git"),
        &["config", "uploadpack.allowFilter", "true"],
    );
    std::fs::create_dir_all(fx.path("seed/changelog")).unwrap();
    std::fs::write(fx.path("seed/changelog/entry.md"), "x").unwrap();
    fx.commit(GOOD);
    git(
        fx.dir.path(),
        &[
            "clone",
            "--quiet",
            "--depth",
            "1",
            "--filter=blob:none",
            "--sparse",
            &fx.url(),
            "sparse",
        ],
    );
    git(
        &fx.path("sparse"),
        &["sparse-checkout", "set", "--no-cone", "config/nodes/node1"],
    );
    for d in ["sparse", "sparse/.git"] {
        chmod(&fx.path(d), 0o755);
    }
    chmod(&fx.path("sparse/.git/config"), 0o644);
    let policy = fx.path(&format!("sparse/{NODE}"));
    chmod(&policy, 0o644);
    let cfg = fx.config_at(policy.to_str().unwrap().to_string());
    fx.commit(GOOD2);
    assert_eq!(sync(&cfg).unwrap().digest, digest(GOOD2));
    assert_eq!(std::fs::read_to_string(&policy).unwrap(), GOOD2);
    assert!(fixed::lstat(fx.path("sparse/changelog").to_str().unwrap()).is_err());
}

#[test]
fn a_synced_policy_that_fails_validation_is_an_error() {
    let Some(fx) = Fx::new() else { return };
    fx.commit(BAD);
    let e = sync(&fx.config()).unwrap_err();
    assert!(
        matches!(&e, SyncError::Policy { source, .. } if matches!(**source, LoadError::Policy { .. })),
        "{e}"
    );
    // The work tree and the live file are untouched.
    assert_eq!(fx.on_disk(), GOOD);
    assert_eq!(
        check(&fx.config().load, fx.config().check).unwrap().digest,
        digest(GOOD)
    );
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::ValidationFailed);
    assert_eq!(h.data["reason"], "policy");
    // A later good push repairs it.
    fx.commit(GOOD2);
    assert_eq!(sync(&fx.config()).unwrap().digest, digest(GOOD2));
}

#[test]
fn credentials_must_exist_and_grant_nothing_to_group_or_other() {
    let Some(fx) = Fx::new() else { return };
    fx.commit(GOOD2);
    for mode in [0o640, 0o604, 0o660] {
        chmod(&fx.path("creds"), mode);
        let e = sync(&fx.config()).unwrap_err();
        assert!(
            matches!(
                e,
                SyncError::CredentialsUnsafe {
                    problem: Problem::Accessible { .. },
                    ..
                }
            ),
            "{mode:o}: {e}"
        );
        assert_eq!(HelperError::from(e).data["rule"], "state_credentials");
    }
    std::fs::remove_file(fx.path("creds")).unwrap();
    let e = sync(&fx.config()).unwrap_err();
    assert!(matches!(e, SyncError::CredentialsMissing { .. }), "{e}");
    assert_eq!(HelperError::from(e).kind, ErrorKind::Unavailable);
    // Nothing was fetched.
    assert_eq!(fx.on_disk(), GOOD);
}

#[test]
fn credentials_owned_by_another_uid_are_refused() {
    let Some(fx) = Fx::new() else { return };
    let mut cfg = fx.config();
    // The fixture is the test's; expect another owner for everything.
    cfg.load.expected_owner = own_uid() + 1;
    let e = sync(&cfg).unwrap_err();
    // The clone is checked first, with the same owner rule.
    assert!(
        matches!(
            e,
            SyncError::CloneUnsafe {
                problem: Problem::WrongOwner { .. },
                ..
            }
        ),
        "{e}"
    );
    let e = check_credentials(&cfg.credentials, own_uid() + 1).unwrap_err();
    assert!(
        matches!(
            e,
            SyncError::CredentialsUnsafe {
                problem: Problem::WrongOwner { .. },
                ..
            }
        ),
        "{e}"
    );
}

#[test]
fn a_policy_outside_a_work_tree_is_refused() {
    let Some(fx) = Fx::new() else { return };
    let plain = fx.path("plain/policy.toml");
    std::fs::create_dir_all(plain.parent().unwrap()).unwrap();
    std::fs::write(&plain, GOOD).unwrap();
    let e = sync(&fx.config_at(plain.to_str().unwrap().to_string())).unwrap_err();
    assert!(matches!(e, SyncError::NotAClone { .. }), "{e}");
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::Unavailable);
    assert_eq!(h.data["feature"], "state_clone");
    // A relative path is no clone either.
    assert!(matches!(
        find_clone("relative/policy.toml"),
        Err(SyncError::NotAClone { .. })
    ));
}

#[test]
fn a_writable_git_config_or_a_gitfile_is_refused() {
    let Some(fx) = Fx::new() else { return };
    chmod(&fx.path("clone/.git/config"), 0o664);
    let e = sync(&fx.config()).unwrap_err();
    assert!(
        matches!(&e, SyncError::CloneUnsafe { path, problem: Problem::Writable { .. } } if path.ends_with(".git/config")),
        "{e}"
    );
    assert_eq!(HelperError::from(e).data["rule"], "state_clone");
    chmod(&fx.path("clone/.git/config"), 0o644);
    chmod(&fx.path("clone"), 0o775);
    assert!(matches!(
        sync(&fx.config()),
        Err(SyncError::CloneUnsafe {
            problem: Problem::Writable { .. },
            ..
        })
    ));
    chmod(&fx.path("clone"), 0o755);
    // A `.git` file (a linked worktree or submodule) is not a clone this op
    // acts on.
    std::fs::rename(fx.path("clone/.git"), fx.path("gitdir")).unwrap();
    std::fs::write(fx.path("clone/.git"), b"gitdir: ../gitdir\n").unwrap();
    assert!(matches!(
        sync(&fx.config()),
        Err(SyncError::CloneUnsafe {
            problem: Problem::WrongKind { .. },
            ..
        })
    ));
}

#[test]
fn a_detached_head_has_no_branch_to_fetch() {
    let Some(fx) = Fx::new() else { return };
    git(&fx.path("clone"), &["checkout", "--quiet", "--detach"]);
    let e = sync(&fx.config()).unwrap_err();
    assert!(matches!(e, SyncError::NoBranch { .. }), "{e}");
    assert_eq!(HelperError::from(e).kind, ErrorKind::Conflict);
}

#[test]
fn without_git_the_op_is_unavailable() {
    let Some(fx) = Fx::new() else { return };
    let mut cfg = fx.config();
    cfg.programs = Arc::new(Programs::none(Platform::Debian));
    let h = HelperError::from(sync(&cfg).unwrap_err());
    assert_eq!(h.kind, ErrorKind::Unavailable);
    assert_eq!(h.data["feature"], "git");
}

#[test]
fn branch_names_cannot_become_flags_or_refspecs() {
    for ok in ["master", "main", "release/v1.2", "a_b-c.d"] {
        assert_eq!(BranchName::parse(ok).unwrap().as_str(), ok);
    }
    for bad in [
        "",
        "-x",
        "--upload-pack=touch /tmp/x",
        "a..b",
        "a b",
        "a:b",
        "+a",
        "a*",
        "a/",
        "/a",
        "a//b",
        ".a",
        "a/.b",
        "x.lock",
        "a\nb",
        "a\\b",
        "ref^",
        "@{u}",
    ] {
        assert!(BranchName::parse(bad).is_err(), "{bad:?}");
    }
    assert!(BranchName::parse(&"a".repeat(256)).is_err());
}

#[test]
fn every_git_command_carries_its_fixed_flags() {
    let progs = Programs::for_tests(Platform::Debian, &[(Program::Git, "/bin/sh")]);
    let git = progs.get(Program::Git).unwrap();
    let dir = fixed::open_nofollow("/", OFlags::RDONLY | OFlags::DIRECTORY).unwrap();
    let branch = BranchName::parse("master").unwrap();
    let helper = CredentialHelper::for_file(STATE_CREDENTIALS_PATH).unwrap();
    let cmd = fetch_cmd(git, dir.as_fd(), &helper)
        .unwrap()
        .end_of_options()
        .lit("origin")
        .arg(&branch)
        .unwrap();
    assert_eq!(
        cmd.summary().0,
        [
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "credential.helper=",
            "-c",
            "credential.helper=store --file=/root/.config/git/credentials-hlctrl-state",
            "fetch",
            "--depth=1",
            "--quiet",
            "--no-tags",
            "--no-recurse-submodules",
            "--",
            "origin",
            "master",
        ]
    );
    for pair in crate::exec::cmd::GIT_ENV {
        assert!(cmd.environment().contains(&pair), "{pair:?}");
    }
}

#[test]
fn a_credentials_path_the_shell_would_read_otherwise_is_refused() {
    for bad in [
        "relative/creds",
        "/a b",
        "/a;touch /tmp/x",
        "/a$(x)",
        "/a`x`",
        "/a\nb",
        "/a'b",
    ] {
        assert_eq!(
            CredentialHelper::for_file(bad),
            Err(Problem::NotAPlainPath),
            "{bad:?}"
        );
        assert!(matches!(
            check_credentials(bad, own_uid()),
            Err(SyncError::CredentialsUnsafe {
                problem: Problem::NotAPlainPath,
                ..
            })
        ));
    }
}
