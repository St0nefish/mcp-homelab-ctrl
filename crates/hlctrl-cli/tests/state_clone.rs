//! Hermetic tests of the CLI-managed `homelab-state` clone.
//!
//! They run the real `hlctrl` binary against a throwaway local git repo used
//! as `HL_STATE_URL`; nothing touches the network or the user's own clone.
//! An explicit `HL_STATE_REPO` turns syncing off, so tests that exercise it
//! also set `HL_STATE_SYNC=auto`.

use std::path::Path;
use std::process::{Command, Output};

const NODES_YAML: &str = "nodes:\n  alpha:\n    ssh_host: alpha.invalid\n    ssh_user: hlctrl\n    context: null\n    docker_root: /srv/docker\n    zfs: false\n    roles: []\n    enabled: true\n";

fn git(dir: &Path, args: &[&str]) {
    let st = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .arg("-C")
        .arg(dir)
        .args(args)
        .status()
        .expect("git runs");
    assert!(st.success(), "git {args:?} failed");
}

/// A local origin with `inventory/nodes.yaml` committed on `master`.
fn origin() -> tempfile::TempDir {
    let o = tempfile::tempdir().unwrap();
    git(o.path(), &["init", "-q", "-b", "master"]);
    std::fs::create_dir_all(o.path().join("inventory")).unwrap();
    std::fs::write(o.path().join("inventory/nodes.yaml"), NODES_YAML).unwrap();
    git(o.path(), &["add", "."]);
    git(o.path(), &["commit", "-q", "-m", "inventory"]);
    o
}

/// `hlctrl` with a clean environment, pointed at `root` / `url`.
fn hlctrl(root: &Path, url: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hlctrl"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.parent().unwrap())
        .env("HL_STATE_REPO", root)
        .env("HL_STATE_URL", url)
        .env("HL_STATE_SYNC", "auto")
        .args(args)
        .output()
        .expect("hlctrl runs")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn state_path_prints_the_state_root() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("clone");
    let out = hlctrl(&root, Path::new("unused"), &["state", "path"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out).trim_end(), root.display().to_string());
    assert!(!root.exists(), "`state path` must not clone");
}

#[test]
fn state_path_defaults_under_xdg_data_home() {
    let t = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_hlctrl"))
        .env_clear()
        .env("XDG_DATA_HOME", t.path())
        .args(["state", "path"])
        .output()
        .expect("hlctrl runs");
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        stdout(&out).trim_end(),
        t.path().join("hlctrl/homelab-state").display().to_string()
    );
}

#[test]
fn state_sync_clones_then_updates() {
    let o = origin();
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("clone");

    let out = hlctrl(&root, o.path(), &["--output", "json", "state", "sync"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("\"cloned\""), "{}", stdout(&out));
    assert!(root.join("inventory/nodes.yaml").is_file());

    std::fs::write(o.path().join("extra"), "x").unwrap();
    git(o.path(), &["add", "extra"]);
    git(o.path(), &["commit", "-q", "-m", "more"]);

    // `state sync` is forced: it pulls even inside the freshness window.
    let out = hlctrl(&root, o.path(), &["--output", "json", "state", "sync"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("\"updated\""), "{}", stdout(&out));
    assert!(root.join("extra").is_file());
}

#[test]
fn state_sync_off_touches_nothing() {
    let o = origin();
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("clone");
    let out = Command::new(env!("CARGO_BIN_EXE_hlctrl"))
        .env_clear()
        .env("HL_STATE_REPO", &root)
        .env("HL_STATE_URL", o.path())
        .env("HL_STATE_SYNC", "off")
        .args(["--output", "json", "state", "sync"])
        .output()
        .expect("hlctrl runs");
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("\"disabled\""), "{}", stdout(&out));
    assert!(!root.exists());
}

#[test]
fn state_sync_fails_when_the_remote_is_unreachable_and_there_is_no_clone() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("clone");
    let out = hlctrl(&root, &t.path().join("no-such-origin"), &["state", "sync"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("failed to sync the state repo"));
}

#[test]
fn a_normal_command_syncs_first() {
    let o = origin();
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("clone");

    let out = hlctrl(&root, o.path(), &["--output", "json", "nodes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(root.join(".git").exists(), "the command cloned the state");
    let json: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["nodes"][0]["name"], "alpha");
}

#[test]
fn an_unreachable_remote_with_an_existing_clone_warns_and_proceeds() {
    let o = origin();
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("clone");
    let out = hlctrl(&root, o.path(), &["--output", "json", "nodes"]);
    assert!(out.status.success(), "{}", stderr(&out));

    // Origin vanishes, and the freshness window is made to have lapsed.
    let gone = t.path().join("gone");
    std::fs::rename(o.path(), &gone).unwrap();
    std::fs::remove_file(root.join(".git/FETCH_HEAD")).ok();

    let out = hlctrl(&root, o.path(), &["--output", "json", "nodes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("warning: state repo not refreshed"),
        "{}",
        stderr(&out)
    );
    let json: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["nodes"][0]["name"], "alpha");

    // Put it back so the TempDir drop finds its directory.
    std::fs::rename(&gone, o.path()).unwrap();
}
