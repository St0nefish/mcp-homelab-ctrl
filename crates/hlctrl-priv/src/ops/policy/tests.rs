#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures: a temp origin and clone built with plain paths"
)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

mod bootstrap;

use super::*;
use crate::exec::testing::{git_fixture, git_fixture_io};
use crate::fsops::accounts::AccountDb;
use crate::policy::load::check;
use crate::proto::ops::Platform;
use crate::proto::stream::Sha256Hex;

const GIT: &str = "/usr/bin/git";
const NODE: &str = "config/nodes/node1/policy.toml";
const GOOD: &str = "version = 1\npeer_uid = 990\n\n[roots.srv]\npath = \"/srv\"\nprojects = true\n\n[fs]\nallow_paths = [\"/srv/**\"]\n";
const GOOD2: &str = "version = 1\npeer_uid = 990\n\n[roots.data]\npath = \"/srv\"\nprojects = true\n\n[fs]\nallow_paths = [\"/srv/**\"]\n";
const BAD: &str = "version = 1\npeer_uid = 0\n";
/// [`GOOD2`] in YAML.
const GOOD_YAML: &str = "version: 1\npeer_uid: 990\nroots:\n  data:\n    path: /srv\n    projects: true\nfs:\n  allow_paths:\n    - \"/srv/**\"\n";
/// The node's YAML file, beside [`NODE`].
const NODE_YAML: &str = "config/nodes/node1/policy.yaml";
/// Valid, but for another controller account.
const FOREIGN: &str =
    "version = 1\npeer_uid = 991\n\n[roots.srv]\npath = \"/srv\"\nprojects = true\n";
/// The `peer_uid` the connection's policy names.
const UID: u32 = 990;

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
            // Canonical: the resolved target is named by the kernel.
            credentials_anchor: std::fs::canonicalize(self.dir.path())
                .unwrap()
                .to_str()
                .unwrap()
                .to_string(),
            bootstrap: None,
            programs: Arc::new(Programs::for_tests(
                Platform::Debian,
                &[(Program::Git, GIT)],
            )),
            lock_wait: Duration::from_millis(200),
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
    assert_eq!(sync(&cfg, UID).unwrap().digest, digest(GOOD));
    fx.commit(GOOD2);
    let r = sync(&cfg, UID).unwrap();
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
    assert_eq!(sync(&cfg, UID).unwrap().digest, digest(GOOD2));
    assert_eq!(std::fs::read_to_string(&policy).unwrap(), GOOD2);
    assert!(fixed::lstat(fx.path("sparse/changelog").to_str().unwrap()).is_err());
}

#[test]
fn a_synced_policy_that_fails_validation_is_an_error() {
    let Some(fx) = Fx::new() else { return };
    fx.commit(BAD);
    let e = sync(&fx.config(), UID).unwrap_err();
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
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(GOOD2));
}

#[test]
fn credentials_must_exist_and_grant_nothing_to_group_or_other() {
    let Some(fx) = Fx::new() else { return };
    fx.commit(GOOD2);
    for mode in [0o640, 0o604, 0o660] {
        chmod(&fx.path("creds"), mode);
        let e = sync(&fx.config(), UID).unwrap_err();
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
        assert_eq!(HelperError::from(e).data["rule"], "config_credentials");
    }
    std::fs::remove_file(fx.path("creds")).unwrap();
    let e = sync(&fx.config(), UID).unwrap_err();
    assert!(matches!(e, SyncError::CredentialsMissing { .. }), "{e}");
    assert_eq!(HelperError::from(e).kind, ErrorKind::Unavailable);
    // Nothing was fetched.
    assert_eq!(fx.on_disk(), GOOD);
}

/// Replace the fixture's credentials with a symlink to `target`.
fn link_creds(fx: &Fx, target: &Path) {
    std::fs::remove_file(fx.path("creds")).unwrap();
    std::os::unix::fs::symlink(target, fx.path("creds")).unwrap();
}

/// A `0600` credentials file in a fresh `0700` directory `name` of the
/// fixture; returns its path.
fn secret_in(fx: &Fx, name: &str) -> PathBuf {
    std::fs::create_dir(fx.path(name)).unwrap();
    chmod(&fx.path(name), 0o700);
    let file = fx.path(name).join("secret");
    std::fs::write(&file, b"").unwrap();
    chmod(&file, 0o600);
    file
}

#[test]
fn a_symlinked_credentials_file_is_read_through_its_resolved_target() {
    let Some(fx) = Fx::new() else { return };
    fx.commit(GOOD2);
    let secret = secret_in(&fx, "store");
    link_creds(&fx, &secret);
    let cfg = fx.config();
    let real = std::fs::canonicalize(&secret).unwrap();
    let helper =
        check_credentials(&cfg.credentials, GIT, own_uid(), &cfg.credentials_anchor).unwrap();
    // git reads the path that was checked, not the link.
    assert_eq!(
        helper,
        CredentialHelper::for_file(GIT, real.to_str().unwrap()).unwrap()
    );
    assert_eq!(sync(&cfg, UID).unwrap().digest, digest(GOOD2));
}

#[test]
fn a_chain_of_symlinks_resolves_to_the_final_target() {
    let Some(fx) = Fx::new() else { return };
    let secret = secret_in(&fx, "store");
    let hop = fx.path("store/hop");
    std::os::unix::fs::symlink(&secret, &hop).unwrap();
    link_creds(&fx, &hop);
    let cfg = fx.config();
    let helper =
        check_credentials(&cfg.credentials, GIT, own_uid(), &cfg.credentials_anchor).unwrap();
    let real = std::fs::canonicalize(&secret).unwrap();
    assert_eq!(
        helper,
        CredentialHelper::for_file(GIT, real.to_str().unwrap()).unwrap()
    );
}

#[test]
fn a_symlink_to_credentials_that_fail_the_checks_is_refused() {
    let Some(fx) = Fx::new() else { return };
    let secret = secret_in(&fx, "store");
    link_creds(&fx, &secret);
    let cfg = fx.config();
    let check = |owner| {
        check_credentials(&cfg.credentials, GIT, owner, &cfg.credentials_anchor).unwrap_err()
    };

    // The target grants group or other something.
    chmod(&secret, 0o644);
    let e = check(own_uid());
    assert!(
        matches!(
            e,
            SyncError::CredentialsTargetUnsafe {
                problem: Problem::Accessible { .. },
                ..
            }
        ),
        "{e}"
    );
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::Denied);
    assert_eq!(h.data["rule"], "config_credentials");
    // The wire names the file that failed, not the link.
    assert_eq!(
        h.data["target"],
        std::fs::canonicalize(&secret).unwrap().to_str().unwrap()
    );
    chmod(&secret, 0o600);

    // The target, and the directories above it, belong to someone else.
    let e = check(own_uid() + 1);
    assert!(
        matches!(
            e,
            SyncError::CredentialsTargetUnsafe {
                problem: Problem::WrongOwner { .. },
                ..
            }
        ),
        "{e}"
    );

    // The directory holding the target can be written by group or other.
    chmod(&fx.path("store"), 0o770);
    let e = check(own_uid());
    assert!(
        matches!(
            e,
            SyncError::CredentialsTargetUnsafe {
                problem: Problem::Writable { .. },
                ..
            }
        ),
        "{e}"
    );
    chmod(&fx.path("store"), 0o700);

    // So can a directory further up, down to the anchor.
    std::fs::create_dir(fx.path("store/inner")).unwrap();
    let inner = fx.path("store/inner/secret");
    std::fs::write(&inner, b"").unwrap();
    chmod(&inner, 0o600);
    link_creds(&fx, &inner);
    chmod(&fx.path("store"), 0o707);
    let e = check(own_uid());
    assert!(
        matches!(
            e,
            SyncError::CredentialsTargetUnsafe {
                problem: Problem::Writable { .. },
                ..
            }
        ),
        "{e}"
    );
    chmod(&fx.path("store"), 0o700);
    assert!(check_credentials(&cfg.credentials, GIT, own_uid(), &cfg.credentials_anchor).is_ok());
}

#[test]
fn a_failure_after_the_credentials_moved_is_retried_with_the_new_target() {
    let Some(fx) = Fx::new() else { return };
    let old = secret_in(&fx, "gen1");
    let new = secret_in(&fx, "gen2");
    link_creds(&fx, &new);
    let cfg = fx.config();
    let stale = || {
        let real = std::fs::canonicalize(&old).unwrap();
        CredentialHelper::for_file(GIT, real.to_str().unwrap()).unwrap()
    };
    let current = std::fs::canonicalize(&new).unwrap();
    let current = CredentialHelper::for_file(GIT, current.to_str().unwrap()).unwrap();
    let boom = || SyncError::NotAClone {
        policy: String::new(),
    };

    // The old generation fails, the new one works: one retry, and the
    // helper is replaced for the steps that follow.
    let mut helper = stale();
    let calls = std::cell::Cell::new(0);
    let out = with_current_credentials(&cfg, GIT, &mut helper, |h| {
        calls.set(calls.get() + 1);
        if *h == current { Ok(7) } else { Err(boom()) }
    });
    assert_eq!(out.unwrap(), 7);
    assert_eq!(calls.get(), 2);
    assert_eq!(helper, current);

    // Credentials that did not move: the first failure stands, no retry.
    let mut helper = current.clone();
    calls.set(0);
    let e = with_current_credentials::<()>(&cfg, GIT, &mut helper, |_| {
        calls.set(calls.get() + 1);
        Err(boom())
    })
    .unwrap_err();
    assert!(matches!(e, SyncError::NotAClone { .. }), "{e}");
    assert_eq!(calls.get(), 1);

    // Credentials that now fail the checks: that error is the one reported.
    let mut helper = stale();
    chmod(&new, 0o644);
    let e = with_current_credentials::<()>(&cfg, GIT, &mut helper, |_| Err(boom())).unwrap_err();
    assert!(
        matches!(e, SyncError::CredentialsTargetUnsafe { .. }),
        "{e}"
    );
}

#[test]
fn a_dangling_credentials_symlink_is_missing_credentials() {
    let Some(fx) = Fx::new() else { return };
    link_creds(&fx, &fx.path("nowhere"));
    let cfg = fx.config();
    let e = sync(&cfg, UID).unwrap_err();
    assert!(matches!(e, SyncError::CredentialsMissing { .. }), "{e}");
    assert_eq!(HelperError::from(e).kind, ErrorKind::Unavailable);
}

#[test]
fn credentials_owned_by_another_uid_are_refused() {
    let Some(fx) = Fx::new() else { return };
    let mut cfg = fx.config();
    // The fixture is the test's; expect another owner for everything.
    cfg.load.expected_owner = own_uid() + 1;
    let e = sync(&cfg, UID).unwrap_err();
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
    let e = check_credentials(
        &cfg.credentials,
        GIT,
        own_uid() + 1,
        &cfg.credentials_anchor,
    )
    .unwrap_err();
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
    let e = sync(&fx.config_at(plain.to_str().unwrap().to_string()), UID).unwrap_err();
    assert!(matches!(e, SyncError::NotAClone { .. }), "{e}");
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::Unavailable);
    assert_eq!(h.data["feature"], "config_clone");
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
    let e = sync(&fx.config(), UID).unwrap_err();
    assert!(
        matches!(&e, SyncError::CloneUnsafe { path, problem: Problem::Writable { .. } } if path.ends_with(".git/config")),
        "{e}"
    );
    assert_eq!(HelperError::from(e).data["rule"], "config_clone");
    chmod(&fx.path("clone/.git/config"), 0o644);
    chmod(&fx.path("clone"), 0o775);
    assert!(matches!(
        sync(&fx.config(), UID),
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
        sync(&fx.config(), UID),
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
    let e = sync(&fx.config(), UID).unwrap_err();
    assert!(matches!(e, SyncError::NoBranch { .. }), "{e}");
    assert_eq!(HelperError::from(e).kind, ErrorKind::Conflict);
}

#[test]
fn without_git_the_op_is_unavailable() {
    let Some(fx) = Fx::new() else { return };
    let mut cfg = fx.config();
    cfg.programs = Arc::new(Programs::none(Platform::Debian));
    let h = HelperError::from(sync(&cfg, UID).unwrap_err());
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
    let helper = CredentialHelper::for_file("/bin/sh", CONFIG_CREDENTIALS_PATH).unwrap();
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
            "credential.helper=!f() { if test \"$1\" = get; then exec /bin/sh credential-store --file=/root/.config/git/credentials-hlctrl-config get; fi; }; f",
            "fetch",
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
            CredentialHelper::for_file(GIT, bad),
            Err(Problem::NotAPlainPath),
            "{bad:?}"
        );
        assert!(matches!(
            check_credentials(bad, GIT, own_uid(), "/"),
            Err(SyncError::CredentialsUnsafe {
                problem: Problem::NotAPlainPath,
                ..
            })
        ));
    }
}

fn commit_id(dir: &Path, rev: &str) -> String {
    let out = git_fixture_io(GIT, dir, &["rev-parse", "--verify", rev], b"");
    crate::line::strip_line_ending(std::str::from_utf8(&out).unwrap()).to_string()
}

#[test]
fn a_rewound_branch_is_refused_and_the_installed_policy_stays() {
    let Some(fx) = Fx::new() else { return };
    fx.commit(GOOD2);
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(GOOD2));
    let installed = commit_id(&fx.path("clone"), "HEAD");
    // The branch is moved back to the first commit and force-pushed.
    let seed = fx.path("seed");
    git(&seed, &["reset", "--quiet", "--hard", "HEAD~1"]);
    git(
        &seed,
        &[
            "push",
            "--quiet",
            "--force",
            &fx.url(),
            "HEAD:refs/heads/master",
        ],
    );
    let e = sync(&fx.config(), UID).unwrap_err();
    assert!(matches!(e, SyncError::NotFastForward { .. }), "{e}");
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::Conflict);
    assert_eq!(h.data["reason"], "not_fast_forward");
    assert_eq!(h.data["installed"], installed.as_str());
    assert_eq!(fx.on_disk(), GOOD2);
    assert_eq!(commit_id(&fx.path("clone"), "HEAD"), installed);
    // A new commit on top of the rewound branch does not descend either.
    fx.commit(&format!("{GOOD}# rewritten\n"));
    let r = sync(&fx.config(), UID);
    assert!(matches!(r, Err(SyncError::NotFastForward { .. })), "{r:?}");
    assert_eq!(fx.on_disk(), GOOD2);
}

#[test]
fn several_commits_since_the_installed_one_fast_forward() {
    let Some(fx) = Fx::new() else { return };
    fx.commit(GOOD2);
    fx.commit(GOOD);
    fx.commit(GOOD2);
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(GOOD2));
    assert_eq!(fx.on_disk(), GOOD2);
}

#[test]
fn a_second_sync_waits_for_the_first_and_then_gives_up() {
    let Some(fx) = Fx::new() else { return };
    fx.commit(GOOD2);
    // Another sync (another `serve` process) holds the clone's lock.
    let held = fixed::open_nofollow(
        fx.path("clone/.git").to_str().unwrap(),
        OFlags::RDONLY | OFlags::DIRECTORY,
    )
    .unwrap();
    rustix::fs::flock(&held, FlockOperation::NonBlockingLockExclusive).unwrap();
    let e = sync(&fx.config(), UID).unwrap_err();
    assert!(matches!(e, SyncError::Busy { .. }), "{e}");
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::Locked);
    assert_eq!(h.data["reason"], "policy_sync");
    assert_eq!(fx.on_disk(), GOOD);
    drop(held);
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(GOOD2));
}

#[test]
fn a_git_lock_file_left_in_the_clone_is_reported_not_run_into() {
    let Some(fx) = Fx::new() else { return };
    fx.commit(GOOD2);
    for name in ["index.lock", "shallow.lock", "refs/heads/master.lock"] {
        let lock = fx.path(&format!("clone/.git/{name}"));
        std::fs::write(&lock, b"").unwrap();
        let e = sync(&fx.config(), UID).unwrap_err();
        assert!(
            matches!(&e, SyncError::CloneLocked { lock: l, .. } if l.ends_with(name)),
            "{name}: {e}"
        );
        let h = HelperError::from(e);
        assert_eq!(h.kind, ErrorKind::Conflict);
        assert_eq!(h.data["reason"], "clone_locked");
        assert_eq!(fx.on_disk(), GOOD);
        std::fs::remove_file(&lock).unwrap();
    }
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(GOOD2));
}

#[test]
fn a_policy_for_another_peer_uid_is_refused_unless_none_is_current() {
    let Some(fx) = Fx::new() else { return };
    fx.commit(FOREIGN);
    let e = sync(&fx.config(), UID).unwrap_err();
    assert!(
        matches!(
            e,
            SyncError::PeerUidChanged {
                current: 990,
                synced: 991,
                ..
            }
        ),
        "{e}"
    );
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::ValidationFailed);
    assert_eq!(h.data["reason"], "peer_uid");
    assert_eq!(fx.on_disk(), GOOD);
    // Recovery with no controller account: only root is served, and nothing
    // can be locked out.
    assert_eq!(sync(&fx.config(), 0).unwrap().digest, digest(FOREIGN));
}

#[test]
fn a_checkout_conversion_is_rolled_back_and_the_live_file_kept() {
    let Some(fx) = Fx::new() else { return };
    let installed = commit_id(&fx.path("clone"), "HEAD");
    // The blob is GOOD2 with LF; the checkout would write CRLF.
    std::fs::write(
        fx.path("seed/.gitattributes"),
        format!("{NODE} text eol=crlf\n"),
    )
    .unwrap();
    fx.commit(GOOD2);
    let e = sync(&fx.config(), UID).unwrap_err();
    assert!(
        matches!(&e, SyncError::CheckoutDiffers { validated, found: Some(found), .. }
            if *validated == digest(GOOD2) && *found != digest(GOOD2)),
        "{e}"
    );
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::ValidationFailed);
    assert_eq!(h.data["reason"], "checkout_differs");
    assert_eq!(fx.on_disk(), GOOD);
    assert_eq!(commit_id(&fx.path("clone"), "HEAD"), installed);
    assert!(fixed::lstat(fx.path("clone/.gitattributes").to_str().unwrap()).is_err());
}

#[test]
fn the_blob_and_the_reset_name_the_pinned_commit() {
    let progs = Programs::for_tests(Platform::Debian, &[(Program::Git, "/bin/sh")]);
    let git = progs.get(Program::Git).unwrap();
    let dir = fixed::open_nofollow("/", OFlags::RDONLY | OFlags::DIRECTORY).unwrap();
    let helper = CredentialHelper::for_file("/bin/sh", CONFIG_CREDENTIALS_PATH).unwrap();
    let oid = ObjectId::parse(&"a".repeat(40)).unwrap();
    let reset = reset_cmd(git, dir.as_fd(), &helper, &oid)
        .unwrap()
        .summary()
        .0;
    assert_eq!(
        reset[reset.len() - 6..],
        [
            "reset",
            "--hard",
            "--quiet",
            "--no-recurse-submodules",
            oid.as_str(),
            "--"
        ]
    );
    let blob = FetchedBlob::for_policy(&oid, "/state/config/p.toml", "/state").unwrap();
    assert_eq!(blob.0, format!("{oid}:config/p.toml"));
}

#[test]
fn object_ids_are_hex_of_one_of_the_two_lengths() {
    for ok in ["0".repeat(40), "f".repeat(64), "0123456789abcdef".repeat(4)] {
        assert_eq!(ObjectId::parse(&ok).unwrap().as_str(), ok);
    }
    for bad in [
        String::new(),
        "a".repeat(39),
        "a".repeat(41),
        "A".repeat(40),
        "g".repeat(40),
        format!("-{}", "a".repeat(39)),
        format!("{}\n", "a".repeat(40)),
    ] {
        assert!(ObjectId::parse(&bad).is_err(), "{bad:?}");
    }
}

/// What git does on a `401` (`credential reject`: every helper's `erase`) and
/// on success (`credential approve`: `store`) leaves the credentials file
/// byte-for-byte as it was; `get` still answers from it. git's own `store`
/// helper, run the same way, empties it.
#[test]
fn git_never_rewrites_the_credentials_file() {
    if fixed::lstat(GIT).is_err() {
        eprintln!("skipping: no {GIT}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let creds = dir.path().join("creds");
    let line = b"https://hlctrl:s3cret@git.example.test\n";
    std::fs::write(&creds, line).unwrap();
    chmod(&creds, 0o600);
    let creds_s = creds.to_str().unwrap();
    let helper = CredentialHelper::for_file(GIT, creds_s).unwrap();
    let full = "protocol=https\nhost=git.example.test\nusername=hlctrl\npassword=s3cret\n\n";
    let credential = |helper: &str, action: &str, input: &str| -> String {
        let args = [
            "-c",
            "credential.helper=",
            "-c",
            helper,
            "credential",
            action,
        ];
        String::from_utf8(git_fixture_io(GIT, dir.path(), &args, input.as_bytes())).unwrap()
    };
    let before = std::fs::metadata(&creds).unwrap();
    credential(&helper.0, "reject", full);
    credential(&helper.0, "approve", full);
    assert_eq!(std::fs::read(&creds).unwrap(), line);
    let after = std::fs::metadata(&creds).unwrap();
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());
    assert_eq!(after.permissions().mode() & 0o777, 0o600);
    let filled = credential(
        &helper.0,
        "fill",
        "protocol=https\nhost=git.example.test\n\n",
    );
    assert!(filled.contains("password=s3cret\n"), "{filled}");
    // The contrast: git's `store` helper erases the entry on a reject.
    let store = format!("credential.helper=store --file={creds_s}");
    credential(&store, "reject", full);
    assert!(std::fs::read(&creds).unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// policy.yaml and policy.toml
// ---------------------------------------------------------------------------

impl Fx {
    /// Commit each `(path, Some(text))` as written and each `(path, None)`
    /// as removed, in the seed, and push.
    fn commit_files(&self, files: &[(&str, Option<&str>)]) {
        let seed = self.path("seed");
        for (rel, text) in files {
            match text {
                Some(text) => std::fs::write(seed.join(rel), text).unwrap(),
                None => git(&seed, &["rm", "--quiet", "--", rel]),
            }
        }
        git(&seed, &["add", "."]);
        git(&seed, &["commit", "--quiet", "-m", "policy"]);
        git(
            &seed,
            &["push", "--quiet", &self.url(), "HEAD:refs/heads/master"],
        );
    }

    fn clone_file(&self, rel: &str) -> PathBuf {
        self.path(&format!("clone/{rel}"))
    }

    /// The node configured with the `.yaml` name.
    fn yaml_config(&self) -> SyncConfig {
        self.config_at(self.clone_file(NODE_YAML).to_str().unwrap().to_string())
    }
}

/// The migration itself: the work tree holds `policy.toml`, the fetched
/// commit replaces it with `policy.yaml`. Whichever name the node is
/// configured with, the YAML file is validated, checked out and read back,
/// and the TOML one is gone.
#[test]
fn a_commit_that_replaces_policy_toml_with_policy_yaml_syncs_to_the_yaml() {
    for yaml_configured in [false, true] {
        let Some(fx) = Fx::new() else { return };
        let cfg = if yaml_configured {
            fx.yaml_config()
        } else {
            fx.config()
        };
        assert_eq!(sync(&cfg, UID).unwrap().digest, digest(GOOD));
        fx.commit_files(&[(NODE_YAML, Some(GOOD_YAML)), (NODE, None)]);
        assert_eq!(sync(&cfg, UID).unwrap().digest, digest(GOOD_YAML));
        assert!(!fx.clone_file(NODE).exists());
        let loaded = check(&cfg.load, cfg.check).unwrap();
        assert_eq!(loaded.path, fx.clone_file(NODE_YAML).to_str().unwrap());
        assert_eq!(loaded.digest, digest(GOOD_YAML));
    }
}

/// A commit that adds `policy.yaml` and keeps `policy.toml`: the YAML file
/// wins, and a broken TOML file beside it is never read.
#[test]
fn a_policy_yaml_beside_policy_toml_in_the_commit_wins() {
    let Some(fx) = Fx::new() else { return };
    fx.commit_files(&[(NODE_YAML, Some(GOOD_YAML)), (NODE, Some("not toml ["))]);
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(GOOD_YAML));
    assert_eq!(
        std::fs::read_to_string(fx.clone_file(NODE)).unwrap(),
        "not toml ["
    );
}

/// The reverse: the work tree holds `policy.yaml`, the fetched commit goes
/// back to `policy.toml` only. The TOML file is validated and read back; the
/// YAML one is removed by the checkout and does not linger as the loaded
/// file.
#[test]
fn a_commit_that_goes_back_to_policy_toml_syncs_to_the_toml() {
    let Some(fx) = Fx::new() else { return };
    let cfg = fx.yaml_config();
    fx.commit_files(&[(NODE_YAML, Some(GOOD_YAML)), (NODE, None)]);
    assert_eq!(sync(&cfg, UID).unwrap().digest, digest(GOOD_YAML));
    fx.commit_files(&[(NODE, Some(GOOD)), (NODE_YAML, None)]);
    assert_eq!(sync(&cfg, UID).unwrap().digest, digest(GOOD));
    assert!(!fx.clone_file(NODE_YAML).exists());
    assert_eq!(
        check(&cfg.load, cfg.check).unwrap().path,
        fx.clone_file(NODE).to_str().unwrap()
    );
}

/// A refused `policy.yaml` in the commit is refused even with a good
/// `policy.toml` beside it, and the live file stays.
#[test]
fn a_refused_policy_yaml_is_not_passed_over_for_the_toml() {
    let Some(fx) = Fx::new() else { return };
    fx.commit_files(&[
        (NODE_YAML, Some("version: 1\npeer_uid: &u 990\n")),
        (NODE, Some(GOOD2)),
    ]);
    let e = sync(&fx.config(), UID).unwrap_err();
    assert!(
        matches!(&e, SyncError::Policy { path, source }
            if path.ends_with(NODE_YAML) && matches!(**source, LoadError::Anchor { .. })),
        "{e}"
    );
    assert_eq!(HelperError::from(e).data["reason"], "policy");
    assert_eq!(fx.on_disk(), GOOD);
    assert!(!fx.clone_file(NODE_YAML).exists());

    // A symlink, or a directory, at the YAML name is refused too.
    let seed = fx.path("seed");
    git(&seed, &["rm", "--quiet", "--", NODE_YAML]);
    std::os::unix::fs::symlink("policy.toml", seed.join(NODE_YAML)).unwrap();
    fx.commit_files(&[]);
    let e = sync(&fx.config(), UID).unwrap_err();
    assert!(
        matches!(&e, SyncError::Policy { source, .. }
            if matches!(&**source, LoadError::PolicyFile { source: crate::fsops::FsOpError::Symlink, .. })),
        "{e}"
    );
    std::fs::remove_file(seed.join(NODE_YAML)).unwrap();
    std::fs::create_dir(seed.join(NODE_YAML)).unwrap();
    std::fs::write(seed.join(NODE_YAML).join("x"), "x").unwrap();
    fx.commit_files(&[]);
    let e = sync(&fx.config(), UID).unwrap_err();
    assert!(
        matches!(&e, SyncError::Policy { source, .. }
            if matches!(&**source, LoadError::PolicyFile { source: crate::fsops::FsOpError::WrongKind { found: Kind::Dir, .. }, .. })),
        "{e}"
    );
    assert_eq!(fx.on_disk(), GOOD);
}

/// A commit with neither file is refused and the live file stays.
#[test]
fn a_commit_without_a_policy_file_is_refused() {
    let Some(fx) = Fx::new() else { return };
    std::fs::write(fx.path("seed/config/other"), "x").unwrap();
    fx.commit_files(&[(NODE, None)]);
    let e = sync(&fx.config(), UID).unwrap_err();
    assert!(
        matches!(&e, SyncError::Policy { path, source }
            if path.ends_with(NODE_YAML)
                && matches!(&**source, LoadError::PolicyFile { source: crate::fsops::FsOpError::NotFound { .. }, .. })),
        "{e}"
    );
    assert_eq!(fx.on_disk(), GOOD);
}

/// An untracked `policy.yaml` in the work tree survives the checkout of a
/// commit that holds only `policy.toml` and would be the file loaded: the
/// read-back names it, the sync fails and the clone is reset.
#[test]
fn an_untracked_policy_yaml_shadowing_the_synced_toml_is_rolled_back() {
    let Some(fx) = Fx::new() else { return };
    let installed = commit_id(&fx.path("clone"), "HEAD");
    std::fs::write(fx.clone_file(NODE_YAML), GOOD_YAML).unwrap();
    chmod(&fx.clone_file(NODE_YAML), 0o644);
    fx.commit(GOOD2);
    let e = sync(&fx.config(), UID).unwrap_err();
    assert!(
        matches!(&e, SyncError::CheckoutDiffers { path, found_path: Some(found), .. }
            if path.ends_with(NODE) && found.ends_with(NODE_YAML)),
        "{e}"
    );
    assert_eq!(fx.on_disk(), GOOD);
    assert_eq!(commit_id(&fx.path("clone"), "HEAD"), installed);
}

#[test]
fn candidate_paths_are_made_relative_to_the_clone() {
    assert_eq!(
        relative_to("/state/nodes/n/policy.yaml", "/state"),
        Some("nodes/n/policy.yaml")
    );
    assert_eq!(relative_to("/stateful/p.yaml", "/state"), None);
    assert_eq!(relative_to("/p.yaml", "/"), Some("p.yaml"));
}
