//! First-time bootstrap of the config clone.

use super::*;

/// A bare origin that serves partial clones, holding `nodes/node1/` and
/// `nodes/node2/` with `policy` as node1's file, and a `changelog/` the
/// node's sparse clone must leave out. Returns its URL.
fn boot_origin(fx: &Fx, policy: &str) -> String {
    git(fx.dir.path(), &["init", "--quiet", "--bare", "boot.git"]);
    git(
        &fx.path("boot.git"),
        &["config", "uploadpack.allowFilter", "true"],
    );
    git(fx.dir.path(), &["init", "--quiet", "bootseed"]);
    let seed = fx.path("bootseed");
    for d in ["nodes/node1", "nodes/node2", "changelog"] {
        std::fs::create_dir_all(seed.join(d)).unwrap();
    }
    std::fs::write(seed.join("nodes/node2/policy.yaml"), GOOD).unwrap();
    std::fs::write(seed.join("changelog/entry.md"), "x").unwrap();
    boot_commit(fx, policy);
    format!("file://{}", fx.path("boot.git").display())
}

/// Commit `policy` as node1's file in the bootstrap origin.
fn boot_commit(fx: &Fx, policy: &str) {
    let seed = fx.path("bootseed");
    std::fs::write(seed.join("nodes/node1/policy.yaml"), policy).unwrap();
    git(&seed, &["add", "."]);
    git(&seed, &["commit", "--quiet", "-m", "policy"]);
    git(
        &seed,
        &[
            "push",
            "--quiet",
            fx.path("boot.git").to_str().unwrap(),
            "HEAD:refs/heads/master",
        ],
    );
}

fn boot_dir(fx: &Fx) -> String {
    fx.path("boot").to_str().unwrap().to_string()
}

fn boot_policy_path(fx: &Fx) -> String {
    format!("{}/nodes/node1/policy.yaml", boot_dir(fx))
}

/// A configuration that bootstraps `<tmp>/boot` from `url`.
fn boot_config(fx: &Fx, url: &str) -> SyncConfig {
    fx.config_at(boot_policy_path(fx))
        .with_bootstrap_env(Some(OsStr::new(&boot_dir(fx))), Some(OsStr::new(url)))
}

#[test]
fn a_missing_clone_is_cloned_shallow_and_sparse_then_synced() {
    let Some(fx) = Fx::new() else { return };
    let url = boot_origin(&fx, GOOD);
    let cfg = boot_config(&fx, &url);
    assert_eq!(sync(&cfg, UID).unwrap().digest, digest(GOOD));

    let dir = fx.path("boot");
    assert_eq!(
        std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert!(dir.join(".git/shallow").exists(), "not shallow");
    assert!(dir.join("nodes/node1/policy.yaml").exists());
    // Sparse: neither the other node nor the changelog is checked out.
    assert!(!dir.join("nodes/node2").exists());
    assert!(!dir.join("changelog").exists());
    // The staging directory is gone and the credentials are not stored.
    assert!(!fx.path("boot.bootstrap").exists());
    let config = std::fs::read_to_string(dir.join(".git/config")).unwrap();
    assert!(!config.contains("credential"), "{config}");

    // The clone exists now: the next sync is a plain one and touches nothing.
    let before = std::fs::read(dir.join(".git/config")).unwrap();
    boot_commit(&fx, GOOD2);
    assert_eq!(sync(&cfg, UID).unwrap().digest, digest(GOOD2));
    assert_eq!(std::fs::read(dir.join(".git/config")).unwrap(), before);
}

#[test]
fn an_empty_directory_where_the_clone_goes_is_taken_over() {
    let Some(fx) = Fx::new() else { return };
    let url = boot_origin(&fx, GOOD);
    std::fs::create_dir(fx.path("boot")).unwrap();
    chmod(&fx.path("boot"), 0o700);
    assert_eq!(
        sync(&boot_config(&fx, &url), UID).unwrap().digest,
        digest(GOOD)
    );
}

#[test]
fn bootstrap_removes_nothing_that_is_not_an_empty_directory() {
    let Some(fx) = Fx::new() else { return };
    let url = boot_origin(&fx, GOOD);
    let cfg = boot_config(&fx, &url);
    for blocker in ["boot", "boot.bootstrap"] {
        std::fs::create_dir(fx.path(blocker)).unwrap();
        chmod(&fx.path(blocker), 0o755);
        std::fs::write(fx.path(blocker).join("keep"), b"x").unwrap();
        let e = sync(&cfg, UID).unwrap_err();
        assert!(matches!(e, SyncError::BootstrapBlocked { .. }), "{e}");
        let h = HelperError::from(e);
        assert_eq!(h.kind, ErrorKind::Denied);
        assert_eq!(h.data["rule"], "config_clone");
        assert!(fx.path(blocker).join("keep").exists());
        std::fs::remove_dir_all(fx.path(blocker)).unwrap();
    }
    assert!(sync(&cfg, UID).is_ok());
}

#[test]
fn a_clone_further_up_is_not_adopted_as_the_node_clone() {
    let Some(fx) = Fx::new() else { return };
    let url = boot_origin(&fx, GOOD);
    git(fx.dir.path(), &["init", "--quiet", "."]);
    let e = sync(&boot_config(&fx, &url), UID).unwrap_err();
    assert!(matches!(e, SyncError::BootstrapDirMismatch { .. }), "{e}");
    assert_eq!(HelperError::from(e).kind, ErrorKind::Denied);
    assert!(!fx.path("boot").exists());
}

#[test]
fn a_policy_that_fails_validation_leaves_the_clone_for_the_next_sync_to_repair() {
    let Some(fx) = Fx::new() else { return };
    let url = boot_origin(&fx, BAD);
    let cfg = boot_config(&fx, &url);
    let e = sync(&cfg, UID).unwrap_err();
    assert!(matches!(e, SyncError::Policy { .. }), "{e}");
    assert!(fx.path("boot/.git").exists());
    boot_commit(&fx, GOOD);
    assert_eq!(sync(&cfg, UID).unwrap().digest, digest(GOOD));
}

#[test]
fn without_a_configured_url_a_missing_clone_is_still_not_a_clone() {
    let Some(fx) = Fx::new() else { return };
    boot_origin(&fx, GOOD);
    let cfg = fx.config_at(boot_policy_path(&fx));
    let e = sync(&cfg, UID).unwrap_err();
    assert!(matches!(e, SyncError::NotAClone { .. }), "{e}");
    assert!(!fx.path("boot").exists());
}

#[test]
fn bootstrap_needs_the_credentials_and_leaves_nothing_without_them() {
    let Some(fx) = Fx::new() else { return };
    let url = boot_origin(&fx, GOOD);
    std::fs::remove_file(fx.path("creds")).unwrap();
    let e = sync(&boot_config(&fx, &url), UID).unwrap_err();
    assert!(matches!(e, SyncError::CredentialsMissing { .. }), "{e}");
    assert!(!fx.path("boot").exists());
    assert!(!fx.path("boot.bootstrap").exists());
}

#[test]
fn a_failed_clone_leaves_no_directory_behind() {
    let Some(fx) = Fx::new() else { return };
    let url = format!("file://{}", fx.path("no-such-origin.git").display());
    let e = sync(&boot_config(&fx, &url), UID).unwrap_err();
    assert!(matches!(e, SyncError::Exec(_)), "{e}");
    assert!(!fx.path("boot").exists());
    assert!(!fx.path("boot.bootstrap").exists());
}

#[test]
fn a_second_bootstrap_waits_for_the_first_and_then_gives_up() {
    let Some(fx) = Fx::new() else { return };
    let url = boot_origin(&fx, GOOD);
    let held = fixed::open_nofollow(
        fx.dir.path().to_str().unwrap(),
        OFlags::RDONLY | OFlags::DIRECTORY,
    )
    .unwrap();
    rustix::fs::flock(&held, FlockOperation::NonBlockingLockExclusive).unwrap();
    let e = sync(&boot_config(&fx, &url), UID).unwrap_err();
    assert!(matches!(e, SyncError::Busy { .. }), "{e}");
    assert_eq!(HelperError::from(e).kind, ErrorKind::Locked);
    assert!(!fx.path("boot").exists());
}

#[test]
fn an_unusable_bootstrap_configuration_is_reported_only_when_a_clone_is_missing() {
    let Some(fx) = Fx::new() else { return };
    let mut cfg = fx.config_at(boot_policy_path(&fx));
    cfg.bootstrap = Some(Err("nope".to_string()));
    let e = sync(&cfg, UID).unwrap_err();
    assert!(matches!(e, SyncError::BootstrapConfig { .. }), "{e}");
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::Unavailable);
    assert_eq!(h.data["feature"], "config_bootstrap");

    // An existing clone syncs whatever the bootstrap setting says.
    let mut cfg = fx.config();
    cfg.bootstrap = Some(Err("nope".to_string()));
    assert_eq!(sync(&cfg, UID).unwrap().digest, digest(GOOD));
}

#[test]
fn the_bootstrap_environment_is_parsed_strictly() {
    let policy = "/var/lib/hlctrl-config/nodes/node1/policy.yaml";
    let url = OsStr::new("https://git.example.test/example-org/homelab-ctrl-config.git");
    let parse = |dir: Option<&str>, url: &OsStr, policy: &str| {
        Bootstrap::from_env(dir.map(OsStr::new), Some(url), policy).unwrap()
    };

    // Unset URL: bootstrap is off.
    assert!(Bootstrap::from_env(None, None, policy).is_none());
    // The default directory, and the host from the policy path.
    let b = parse(None, url, policy).unwrap();
    assert_eq!(b.dir, DEFAULT_CONFIG_DIR);
    assert_eq!(b.host.as_str(), "node1");
    assert_eq!(b.split(), ("/var/lib", "hlctrl-config"));
    // An override that agrees with the policy path.
    let b = parse(Some("/srv/cfg"), url, "/srv/cfg/nodes/h.lan/policy.yaml").unwrap();
    assert_eq!((b.split(), b.host.as_str()), (("/srv", "cfg"), "h.lan"));

    // A policy path that is not <dir>/nodes/<host>/policy.yaml.
    assert!(parse(None, url, "/etc/hlctrl/policy.yaml").is_err());
    assert!(parse(Some("/srv/cfg"), url, policy).is_err());
    assert!(parse(None, url, "/var/lib/hlctrl-config/nodes/a/b/policy.yaml").is_err());
    assert!(parse(None, url, "/var/lib/hlctrl-config/nodes/.x/policy.yaml").is_err());
    // A directory that is not plain, absolute and normalized.
    for dir in [
        "", "/", "rel/dir", "/a/", "/a//b", "/a/../b", "/a b", "/a;b",
    ] {
        assert!(parse(Some(dir), url, policy).is_err(), "{dir:?}");
    }
    // An empty URL is an error, not "off".
    assert!(parse(None, OsStr::new(""), policy).is_err());
}

#[test]
fn repository_urls_and_node_names_cannot_become_flags_or_patterns() {
    for ok in [
        "https://git.example.test/o/r.git",
        "ssh://git@git.example.test:222/o/r.git",
        "file:///srv/origin.git",
    ] {
        assert!(RepoUrl::parse(ok).is_ok(), "{ok}");
    }
    for bad in [
        "",
        "-uhttps://x/y",
        "--upload-pack=x",
        "ext::sh -c touch% /tmp/x",
        "ext::https://x/y",
        "git@git.example.test:o/r.git",
        "http://git.example.test/o/r.git",
        "/srv/origin.git",
        "https://",
        "https://x/y z",
        "https://x/y\n",
        "https://x/ÿ",
    ] {
        assert!(RepoUrl::parse(bad).is_err(), "{bad:?}");
    }
    for ok in ["node1", "h.lan", "a_b-c", "9lives"] {
        assert!(NodeName::parse(ok).is_ok(), "{ok}");
    }
    for bad in ["", ".x", "-x", "a/b", "a..b", "a b", "a*", "a!", "a[1]"] {
        assert!(NodeName::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn a_staging_clone_an_interrupted_bootstrap_left_is_finished() {
    let Some(fx) = Fx::new() else { return };
    let url = boot_origin(&fx, GOOD);
    // What a bootstrap leaves when it fails after `git clone`: the clone,
    // not yet restricted to the node's directory.
    git(
        fx.dir.path(),
        &[
            "clone",
            "--quiet",
            "--depth",
            "1",
            "--filter=blob:none",
            "--sparse",
            &url,
            "boot.bootstrap",
        ],
    );
    assert!(fx.path("boot.bootstrap/.git").exists());
    assert_eq!(
        sync(&boot_config(&fx, &url), UID).unwrap().digest,
        digest(GOOD)
    );
    assert!(fx.path("boot/.git").exists());
    assert!(!fx.path("boot.bootstrap").exists());
    assert!(!fx.path("boot/nodes/node2").exists());
}

#[test]
fn the_host_is_taken_only_from_a_policy_yaml_name() {
    let url = OsStr::new("https://git.example.test/example-org/homelab-ctrl-config.git");
    let policy = "/var/lib/hlctrl-config/nodes/node1/policy.yaml";
    let b = Bootstrap::from_env(None, Some(url), policy)
        .unwrap()
        .unwrap();
    assert_eq!(b.host.as_str(), "node1");
    for bad in ["policy.toml", "policy.yml", "node1.yaml", "policy.json"] {
        let policy = format!("/var/lib/hlctrl-config/nodes/node1/{bad}");
        assert!(
            Bootstrap::from_env(None, Some(url), &policy)
                .unwrap()
                .is_err(),
            "{bad}"
        );
    }
}

/// A repository whose node directory holds only a `policy.toml` bootstraps
/// the clone but refuses the sync: the `.toml` file is not read in place of
/// the configured `policy.yaml`. Committing the YAML file repairs it.
#[test]
fn a_bootstrap_from_a_repository_with_only_policy_toml_is_refused() {
    let Some(fx) = Fx::new() else { return };
    let url = boot_origin(&fx, GOOD);
    let seed = fx.path("bootseed");
    git(&seed, &["rm", "--quiet", "--", "nodes/node1/policy.yaml"]);
    // `git rm` removes the directory it left empty.
    std::fs::create_dir_all(seed.join("nodes/node1")).unwrap();
    std::fs::write(seed.join("nodes/node1/policy.toml"), GOOD).unwrap();
    git(&seed, &["add", "."]);
    git(&seed, &["commit", "--quiet", "-m", "toml only"]);
    git(
        &seed,
        &[
            "push",
            "--quiet",
            fx.path("boot.git").to_str().unwrap(),
            "HEAD:refs/heads/master",
        ],
    );
    let cfg = boot_config(&fx, &url);
    let e = sync(&cfg, UID).unwrap_err();
    assert!(
        matches!(&e, SyncError::Policy { path, source }
            if *path == boot_policy_path(&fx)
                && matches!(&**source, LoadError::PolicyFile { source: crate::fsops::FsOpError::NotFound { .. }, .. })),
        "{e}"
    );
    assert!(fx.path("boot/.git").exists());
    assert!(!fx.path("boot/nodes/node1/policy.yaml").exists());
    boot_commit(&fx, GOOD2);
    assert_eq!(sync(&cfg, UID).unwrap().digest, digest(GOOD2));
    assert_eq!(
        std::fs::read_to_string(boot_policy_path(&fx)).unwrap(),
        GOOD2
    );
}
