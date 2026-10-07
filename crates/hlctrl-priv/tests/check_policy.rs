//! `hlctrl-priv check-policy` and the library check behind it.

#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]

use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::process::Command;

use hlctrl_priv::fsops::accounts::AccountDb;
use hlctrl_priv::policy::load::{CheckOpts, LoadConfig, LoadError, check};
use hlctrl_priv::server::peer_cred;

const GOOD: &str = "version = 1\npeer_uid = 990\n\n[roots.srv]\npath = \"/srv\"\nprojects = true\n\n[fs]\nallow_paths = [\"/srv/**\"]\n";

fn own_uid() -> u32 {
    let (a, _b) = UnixStream::pair().unwrap();
    peer_cred(&a).unwrap().uid
}

fn write(dir: &tempfile::TempDir, text: &str, mode: u32) -> String {
    let p = dir.path().join("policy.toml");
    let _ = std::fs::remove_file(&p);
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p.to_str().unwrap().to_string()
}

fn cfg(path: &str, owner: u32) -> LoadConfig {
    let mut c = LoadConfig::production();
    c.policy_path = path.to_string();
    c.expected_owner = owner;
    c.accounts = AccountDb::new("/nonexistent/passwd", "/nonexistent/group");
    c
}

const STATIC_ONLY: CheckOpts = CheckOpts {
    skip_owner: false,
    skip_host: true,
};

#[test]
fn a_good_file_passes_without_the_host_checks() {
    let d = tempfile::tempdir().unwrap();
    let path = write(&d, GOOD, 0o444);
    assert!(check(&cfg(&path, own_uid()), STATIC_ONLY).is_ok());
}

#[test]
fn the_owner_check_applies_unless_skipped() {
    let d = tempfile::tempdir().unwrap();
    let path = write(&d, GOOD, 0o444);
    let other = own_uid() + 1;
    assert!(matches!(
        check(&cfg(&path, other), STATIC_ONLY),
        Err(LoadError::PolicyOwner { .. })
    ));
    let skip = CheckOpts {
        skip_owner: true,
        skip_host: true,
    };
    assert!(check(&cfg(&path, other), skip).is_ok());
}

#[test]
fn a_writable_file_is_refused_even_when_the_owner_check_is_skipped() {
    let d = tempfile::tempdir().unwrap();
    let path = write(&d, GOOD, 0o666);
    let skip = CheckOpts {
        skip_owner: true,
        skip_host: true,
    };
    assert!(matches!(
        check(&cfg(&path, own_uid()), skip),
        Err(LoadError::PolicyMode { .. })
    ));
}

#[test]
fn an_invalid_policy_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let path = write(&d, "version = 1\npeer_uid = 0\n", 0o444);
    assert!(matches!(
        check(&cfg(&path, own_uid()), STATIC_ONLY),
        Err(LoadError::Policy { .. })
    ));
    let path = write(&d, "version = 1\nbogus = 1\n", 0o444);
    assert!(matches!(
        check(&cfg(&path, own_uid()), STATIC_ONLY),
        Err(LoadError::Toml { .. })
    ));
}

#[test]
fn the_host_checks_look_up_peer_uid() {
    let d = tempfile::tempdir().unwrap();
    let path = write(&d, GOOD, 0o444);
    let opts = CheckOpts {
        skip_owner: false,
        skip_host: false,
    };
    // The accounts file does not exist, so the lookup itself fails.
    assert!(matches!(
        check(&cfg(&path, own_uid()), opts),
        Err(LoadError::PeerUidLookup { .. })
    ));
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_hlctrl-priv"))
        .arg("check-policy")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn the_command_exits_0_on_a_good_file_and_1_on_a_bad_one() {
    let d = tempfile::tempdir().unwrap();
    let good = write(&d, GOOD, 0o444);
    // Not owned by root (the test is not root) unless skipped.
    if own_uid() != 0 {
        assert_eq!(run(&[&good, "--no-host-check"]).status.code(), Some(1));
    }
    let ok = run(&[&good, "--no-owner-check", "--no-host-check"]);
    assert_eq!(ok.status.code(), Some(0));
    let bad = write(&d, "version = 1\npeer_uid = 0\n", 0o444);
    let out = run(&[&bad, "--no-owner-check", "--no-host-check"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("policy refused"));
    assert_eq!(run(&[&good, "--bogus"]).status.code(), Some(2));
}
