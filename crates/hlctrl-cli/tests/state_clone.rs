//! Hermetic tests of the CLI-managed clones: `homelab-ctrl-config` (the
//! inventory) and `homelab-state` (the changelog).
//!
//! They run the real `hlctrl` binary against throwaway local git repos used
//! as `HL_CONFIG_URL` and `HL_STATE_URL`; nothing touches the network or the
//! user's own clones. An explicit `HL_*_REPO` turns syncing off, so tests
//! that exercise it also set `HL_*_SYNC=auto`.

use std::path::{Path, PathBuf};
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

/// A local origin with `rel` committed on `master`.
fn origin_with(rel: &str, text: &str) -> tempfile::TempDir {
    let o = tempfile::tempdir().unwrap();
    git(o.path(), &["init", "-q", "-b", "master"]);
    let p = o.path().join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
    git(o.path(), &["add", "."]);
    git(o.path(), &["commit", "-q", "-m", "base"]);
    o
}

/// The config origin (the inventory) and the state origin (a changelog
/// entry).
struct Origins {
    config: tempfile::TempDir,
    state: tempfile::TempDir,
}

fn origins() -> Origins {
    Origins {
        config: origin_with("inventory/nodes.yaml", NODES_YAML),
        state: origin_with("changes/first.md", "entry\n"),
    }
}

/// Where the two clones go under `t`.
struct Roots {
    config: PathBuf,
    state: PathBuf,
}

fn roots(t: &Path) -> Roots {
    Roots {
        config: t.join("config"),
        state: t.join("state"),
    }
}

/// `hlctrl` with a clean environment, pointed at `r` / `o`, both clones
/// synced.
fn hlctrl(r: &Roots, config_url: &Path, state_url: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hlctrl"))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", r.state.parent().unwrap())
        .env("HL_STATE_REPO", &r.state)
        .env("HL_STATE_URL", state_url)
        .env("HL_STATE_SYNC", "auto")
        .env("HL_CONFIG_REPO", &r.config)
        .env("HL_CONFIG_URL", config_url)
        .env("HL_CONFIG_SYNC", "auto")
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

fn commit_extra(origin: &Path) {
    std::fs::write(origin.join("extra"), "x").unwrap();
    git(origin, &["add", "extra"]);
    git(origin, &["commit", "-q", "-m", "more"]);
}

#[test]
fn state_and_config_path_print_their_roots_without_cloning() {
    let t = tempfile::tempdir().unwrap();
    let r = roots(t.path());
    let unused = Path::new("unused");
    let out = hlctrl(&r, unused, unused, &["state", "path"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out).trim_end(), r.state.display().to_string());
    let out = hlctrl(&r, unused, unused, &["config", "path"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out).trim_end(), r.config.display().to_string());
    assert!(
        !r.state.exists() && !r.config.exists(),
        "`path` must not clone"
    );
}

#[test]
fn both_paths_default_under_xdg_data_home() {
    let t = tempfile::tempdir().unwrap();
    for (cmd, dir) in [
        ("state", "homelab-state"),
        ("config", "homelab-ctrl-config"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_hlctrl"))
            .env_clear()
            .env("XDG_DATA_HOME", t.path())
            .args([cmd, "path"])
            .output()
            .expect("hlctrl runs");
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(
            stdout(&out).trim_end(),
            t.path().join("hlctrl").join(dir).display().to_string()
        );
    }
}

#[test]
fn state_sync_clones_then_updates_the_state_clone_only() {
    let o = origins();
    let t = tempfile::tempdir().unwrap();
    let r = roots(t.path());

    let out = hlctrl(
        &r,
        o.config.path(),
        o.state.path(),
        &["--output", "json", "state", "sync"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("\"cloned\""), "{}", stdout(&out));
    assert!(r.state.join("changes/first.md").is_file());
    assert!(
        !r.config.exists(),
        "`state sync` does not touch the config clone"
    );

    commit_extra(o.state.path());
    // `state sync` is forced: it pulls even inside the freshness window.
    let out = hlctrl(
        &r,
        o.config.path(),
        o.state.path(),
        &["--output", "json", "state", "sync"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("\"updated\""), "{}", stdout(&out));
    assert!(r.state.join("extra").is_file());
}

#[test]
fn config_sync_clones_then_updates_the_config_clone_only() {
    let o = origins();
    let t = tempfile::tempdir().unwrap();
    let r = roots(t.path());

    let out = hlctrl(
        &r,
        o.config.path(),
        o.state.path(),
        &["--output", "json", "config", "sync"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("\"cloned\""), "{}", stdout(&out));
    assert!(r.config.join("inventory/nodes.yaml").is_file());
    assert!(
        !r.state.exists(),
        "`config sync` does not touch the state clone"
    );

    commit_extra(o.config.path());
    let out = hlctrl(
        &r,
        o.config.path(),
        o.state.path(),
        &["--output", "json", "config", "sync"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("\"updated\""), "{}", stdout(&out));
    assert!(r.config.join("extra").is_file());
}

#[test]
fn sync_off_touches_nothing() {
    let o = origins();
    let t = tempfile::tempdir().unwrap();
    let r = roots(t.path());
    for (cmd, sync_var) in [("state", "HL_STATE_SYNC"), ("config", "HL_CONFIG_SYNC")] {
        let out = Command::new(env!("CARGO_BIN_EXE_hlctrl"))
            .env_clear()
            .env("HL_STATE_REPO", &r.state)
            .env("HL_STATE_URL", o.state.path())
            .env("HL_CONFIG_REPO", &r.config)
            .env("HL_CONFIG_URL", o.config.path())
            .env(sync_var, "off")
            .args(["--output", "json", cmd, "sync"])
            .output()
            .expect("hlctrl runs");
        assert!(out.status.success(), "{}", stderr(&out));
        assert!(stdout(&out).contains("\"disabled\""), "{}", stdout(&out));
    }
    assert!(!r.state.exists() && !r.config.exists());
}

#[test]
fn a_sync_fails_when_the_remote_is_unreachable_and_there_is_no_clone() {
    let t = tempfile::tempdir().unwrap();
    let r = roots(t.path());
    let none = t.path().join("no-such-origin");
    let out = hlctrl(&r, &none, &none, &["state", "sync"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("failed to sync the state repo"));
    let out = hlctrl(&r, &none, &none, &["config", "sync"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("failed to sync the config repo"));
}

/// A normal command syncs both clones and reads the inventory from the
/// config clone.
#[test]
fn a_normal_command_syncs_both_clones_first() {
    let o = origins();
    let t = tempfile::tempdir().unwrap();
    let r = roots(t.path());

    let out = hlctrl(
        &r,
        o.config.path(),
        o.state.path(),
        &["--output", "json", "nodes"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        r.config.join(".git").exists(),
        "the command cloned the config"
    );
    assert!(
        r.state.join(".git").exists(),
        "the command cloned the state"
    );
    let json: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["nodes"][0]["name"], "alpha");
}

/// The inventory comes from the config clone, never the state clone: a
/// state repo that still carries an inventory is not read.
#[test]
fn the_inventory_is_read_from_the_config_clone_not_the_state_clone() {
    let o = origins();
    let other = NODES_YAML.replace("alpha", "from-state");
    std::fs::create_dir_all(o.state.path().join("inventory")).unwrap();
    std::fs::write(o.state.path().join("inventory/nodes.yaml"), other).unwrap();
    git(o.state.path(), &["add", "."]);
    git(o.state.path(), &["commit", "-q", "-m", "stale inventory"]);
    let t = tempfile::tempdir().unwrap();
    let r = roots(t.path());

    let out = hlctrl(
        &r,
        o.config.path(),
        o.state.path(),
        &["--output", "json", "nodes"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let json: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(json["nodes"][0]["name"], "alpha");
}

/// A missing config clone whose remote cannot be reached stops the command:
/// there is no inventory to fall back on.
#[test]
fn a_command_without_a_config_clone_or_remote_fails() {
    let o = origins();
    let t = tempfile::tempdir().unwrap();
    let r = roots(t.path());
    let out = hlctrl(
        &r,
        &t.path().join("no-such-origin"),
        o.state.path(),
        &["--output", "json", "nodes"],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("failed to sync the config repo"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn an_unreachable_remote_with_an_existing_clone_warns_and_proceeds() {
    let o = origins();
    let t = tempfile::tempdir().unwrap();
    let r = roots(t.path());
    let out = hlctrl(
        &r,
        o.config.path(),
        o.state.path(),
        &["--output", "json", "nodes"],
    );
    assert!(out.status.success(), "{}", stderr(&out));

    // Both origins vanish, and the freshness windows are made to have lapsed.
    let (gone_c, gone_s) = (t.path().join("gone-c"), t.path().join("gone-s"));
    std::fs::rename(o.config.path(), &gone_c).unwrap();
    std::fs::rename(o.state.path(), &gone_s).unwrap();
    std::fs::remove_file(r.config.join(".git/FETCH_HEAD")).ok();
    std::fs::remove_file(r.state.join(".git/FETCH_HEAD")).ok();

    let out = hlctrl(
        &r,
        o.config.path(),
        o.state.path(),
        &["--output", "json", "nodes"],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(err.contains("warning: config repo not refreshed"), "{err}");
    assert!(err.contains("warning: state repo not refreshed"), "{err}");
    let json: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(json["nodes"][0]["name"], "alpha");

    // Put them back so the TempDir drops find their directories.
    std::fs::rename(&gone_c, o.config.path()).unwrap();
    std::fs::rename(&gone_s, o.state.path()).unwrap();
}
