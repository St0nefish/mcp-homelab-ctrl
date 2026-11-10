//! Hermetic tests of the CLI-managed clone of `homelab-state` (the
//! inventory, the server and node policy, the changelog).
//!
//! They run the real `hlctrl` binary against a throwaway local git repo used
//! as `HL_STATE_URL`; nothing touches the network or the user's own clone. An
//! explicit `HL_STATE_REPO` turns syncing off, so tests that exercise it also
//! set `HL_STATE_SYNC=auto`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const NODES_YAML: &str = "nodes:\n  alpha:\n    ssh_host: alpha.invalid\n    ssh_user: hlctrl\n    context: null\n    docker_root: /srv/docker\n    roles: []\n    enabled: true\n";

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

/// A local origin of the state repo on `master`: the inventory and a
/// changelog entry.
fn origin() -> tempfile::TempDir {
    let o = tempfile::tempdir().unwrap();
    git(o.path(), &["init", "-q", "-b", "master"]);
    for (rel, text) in [
        ("inventory/nodes.yaml", NODES_YAML),
        ("changes/first.md", "entry\n"),
    ] {
        let p = o.path().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    git(o.path(), &["add", "."]);
    git(o.path(), &["commit", "-q", "-m", "base"]);
    o
}

/// Where the clone goes under `t`.
fn root(t: &Path) -> PathBuf {
    t.join("state")
}

/// `hlctrl` with a clean environment, pointed at `root` / `url`, synced.
fn hlctrl(root: &Path, url: &Path, args: &[&str]) -> Output {
    hlctrl_env(root, url, &[], args)
}

fn hlctrl_env(root: &Path, url: &Path, env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hlctrl"));
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root.parent().unwrap())
        .env("HL_STATE_REPO", root)
        .env("HL_STATE_URL", url)
        .env("HL_STATE_SYNC", "auto");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.args(args).output().expect("hlctrl runs")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn commit_extra(origin: &Path) {
    std::fs::write(origin.join("extra"), "x").unwrap();
    git(origin, &["add", "extra"]);
    git(origin, &["commit", "-q", "-m", "more"]);
}

#[test]
fn state_path_prints_the_root_without_cloning() {
    let t = tempfile::tempdir().unwrap();
    let r = root(t.path());
    let out = hlctrl(&r, Path::new("unused"), &["state", "path"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out).trim_end(), r.display().to_string());
    assert!(!r.exists(), "`path` must not clone");
}

#[test]
fn the_path_defaults_under_xdg_data_home() {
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
        t.path()
            .join("hlctrl")
            .join("homelab-state")
            .display()
            .to_string()
    );
}

/// `hlctrl config` is gone: no subcommand of that name parses.
#[test]
fn there_is_no_config_subcommand() {
    let t = tempfile::tempdir().unwrap();
    for sub in ["path", "sync"] {
        let out = hlctrl(&root(t.path()), Path::new("unused"), &["config", sub]);
        assert!(!out.status.success(), "`config {sub}` must not parse");
    }
}

/// A retired `HL_CONFIG_*` variable stops every command, naming its
/// replacement, before anything is cloned.
#[test]
fn a_retired_config_variable_stops_the_cli() {
    let o = origin();
    let t = tempfile::tempdir().unwrap();
    let r = root(t.path());
    for (var, replacement) in [
        ("HL_CONFIG_REPO", "HL_STATE_REPO"),
        ("HL_CONFIG_URL", "HL_STATE_URL"),
        ("HL_CONFIG_SYNC", "HL_STATE_SYNC"),
    ] {
        let out = hlctrl_env(&r, o.path(), &[(var, "x")], &["--output", "json", "nodes"]);
        assert!(!out.status.success(), "{var}");
        let err = stderr(&out);
        assert!(err.contains(&format!("{var} (use {replacement})")), "{err}");
    }
    assert!(!r.exists(), "nothing was cloned");
}

#[test]
fn state_sync_clones_then_updates_the_clone() {
    let o = origin();
    let t = tempfile::tempdir().unwrap();
    let r = root(t.path());

    let out = hlctrl(&r, o.path(), &["--output", "json", "state", "sync"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("\"cloned\""), "{}", stdout(&out));
    assert!(r.join("changes/first.md").is_file());
    assert!(r.join("inventory/nodes.yaml").is_file());

    commit_extra(o.path());
    // `state sync` is forced: it pulls even inside the freshness window.
    let out = hlctrl(&r, o.path(), &["--output", "json", "state", "sync"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("\"updated\""), "{}", stdout(&out));
    assert!(r.join("extra").is_file());
}

#[test]
fn sync_off_touches_nothing() {
    let o = origin();
    let t = tempfile::tempdir().unwrap();
    let r = root(t.path());
    let out = Command::new(env!("CARGO_BIN_EXE_hlctrl"))
        .env_clear()
        .env("HL_STATE_REPO", &r)
        .env("HL_STATE_URL", o.path())
        .env("HL_STATE_SYNC", "off")
        .args(["--output", "json", "state", "sync"])
        .output()
        .expect("hlctrl runs");
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("\"disabled\""), "{}", stdout(&out));
    assert!(!r.exists());
}

#[test]
fn a_sync_fails_when_the_remote_is_unreachable_and_there_is_no_clone() {
    let t = tempfile::tempdir().unwrap();
    let none = t.path().join("no-such-origin");
    let out = hlctrl(&root(t.path()), &none, &["state", "sync"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("failed to sync the state repo"));
}

/// A normal command syncs the clone and reads the inventory from it.
#[test]
fn a_normal_command_syncs_the_clone_first() {
    let o = origin();
    let t = tempfile::tempdir().unwrap();
    let r = root(t.path());

    let out = hlctrl(&r, o.path(), &["--output", "json", "nodes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(r.join(".git").exists(), "the command cloned the state repo");
    let json: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["nodes"][0]["name"], "alpha");
}

/// A missing clone whose remote cannot be reached stops the command: there
/// is no inventory to fall back on.
#[test]
fn a_command_without_a_clone_or_remote_fails() {
    let t = tempfile::tempdir().unwrap();
    let out = hlctrl(
        &root(t.path()),
        &t.path().join("no-such-origin"),
        &["--output", "json", "nodes"],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("failed to sync the state repo"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn an_unreachable_remote_with_an_existing_clone_warns_and_proceeds() {
    let o = origin();
    let t = tempfile::tempdir().unwrap();
    let r = root(t.path());
    let out = hlctrl(&r, o.path(), &["--output", "json", "nodes"]);
    assert!(out.status.success(), "{}", stderr(&out));

    // The origin vanishes, and the freshness window is made to have lapsed.
    let gone = t.path().join("gone");
    std::fs::rename(o.path(), &gone).unwrap();
    std::fs::remove_file(r.join(".git/FETCH_HEAD")).ok();

    let out = hlctrl(&r, o.path(), &["--output", "json", "nodes"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("warning: state repo not refreshed"), "{err}");
    let json: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["nodes"][0]["name"], "alpha");

    // Put it back so the TempDir drop finds its directory.
    std::fs::rename(&gone, o.path()).unwrap();
}
