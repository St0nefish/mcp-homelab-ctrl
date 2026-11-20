//! Signed node policy: the pinned `allowed_signers` file and the signature
//! check of the fetched node directory. Real keys (`ssh-keygen -t ed25519`)
//! and real signed commits (`git -c gpg.format=ssh commit -S`).

use std::os::fd::AsRawFd as _;

use super::*;
use crate::exec::testing::ssh_keygen_fixture;
use signers::{NodeDir, Principal, split_signed};

/// The node directory of [`NODE`].
const DIR: &str = "config/nodes/node1";

/// Two key pairs, `k1` and `k2`, in a `keys` directory of the fixture.
pub(super) struct Keys {
    pub(super) k1: PathBuf,
    pub(super) k2: PathBuf,
}

/// The keys, or `None` (the test skips) without `ssh-keygen`.
pub(super) fn keys(fx: &Fx) -> Option<Keys> {
    if fixed::lstat(KEYGEN).is_err() {
        crate::test_require::skip(format!("no {KEYGEN}"));
        return None;
    }
    std::fs::create_dir(fx.path("keys")).unwrap();
    chmod(&fx.path("keys"), 0o700);
    let k1 = fx.path("keys/k1");
    let k2 = fx.path("keys/k2");
    ssh_keygen_fixture(KEYGEN, &k1);
    ssh_keygen_fixture(KEYGEN, &k2);
    Some(Keys { k1, k2 })
}

/// The `allowed_signers` line for the key pair at `key`.
fn signer_line(principal: &str, key: &Path) -> String {
    let public = std::fs::read_to_string(key.with_extension("pub")).unwrap();
    let mut fields = public.split(' ');
    let (kind, blob) = (fields.next().unwrap(), fields.next().unwrap());
    format!("{principal} namespaces=\"git\" {kind} {blob}\n")
}

/// Pin `keys` (each under its own principal) in the fixture's signers file,
/// mode 0644.
pub(super) fn pin(fx: &Fx, keys: &[&Path]) {
    let text: String = keys
        .iter()
        .enumerate()
        .map(|(i, k)| signer_line(&format!("admin{i}@example.test"), k))
        .collect();
    let path = fx.path("allowed_signers");
    let _ = std::fs::remove_file(&path);
    std::fs::write(&path, format!("# pinned policy signers\n{text}")).unwrap();
    chmod(&path, 0o644);
}

/// `git commit` in `dir`, signed with `key` when there is one.
pub(super) fn commit_in(dir: &Path, key: Option<&Path>, message: &str) {
    match key {
        Some(key) => {
            let signing = format!("user.signingkey={}", key.display());
            git(
                dir,
                &[
                    "-c",
                    "gpg.format=ssh",
                    "-c",
                    &signing,
                    "-c",
                    &format!("gpg.ssh.program={KEYGEN}"),
                    "-c",
                    "commit.gpgsign=true",
                    "commit",
                    "--quiet",
                    "-m",
                    message,
                ],
            );
        }
        None => git(dir, &["commit", "--quiet", "-m", message]),
    }
}

impl Fx {
    /// Write each `(path, text)` in the seed, commit (signed with `key` when
    /// there is one) and push.
    fn commit_signed(&self, files: &[(&str, &str)], key: Option<&Path>) {
        self.commit_local(files, key);
        self.push_seed();
    }

    /// [`commit_signed`](Self::commit_signed) without the push, on whatever
    /// branch the seed has checked out.
    fn commit_local(&self, files: &[(&str, &str)], key: Option<&Path>) {
        let seed = self.path("seed");
        for (rel, text) in files {
            let file = seed.join(rel);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, text).unwrap();
        }
        git(&seed, &["add", "."]);
        commit_in(&seed, key, "change");
    }

    fn push_seed(&self) {
        git(
            &self.path("seed"),
            &["push", "--quiet", &self.url(), "HEAD:refs/heads/master"],
        );
    }

    fn head(&self) -> String {
        commit_id(&self.path("clone"), "HEAD")
    }

    fn seed_head(&self) -> String {
        commit_id(&self.path("seed"), "HEAD")
    }
}

/// The refusal of `e`, which must be a [`SyncError::Signature`].
fn refusal(e: &SyncError) -> SignatureRefusal {
    match e {
        SyncError::Signature { refusal, .. } => *refusal,
        other => panic!("not a signature refusal: {other}"),
    }
}

#[test]
fn a_signed_commit_touching_the_node_directory_is_installed() {
    let Some(fx) = Fx::new() else { return };
    let Some(k) = keys(&fx) else { return };
    pin(&fx, &[&k.k1]);
    fx.commit_signed(&[(NODE, GOOD2)], Some(&k.k1));
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(GOOD2));
    assert_eq!(fx.on_disk(), GOOD2);
    // Up to date: nothing to check, nothing changes.
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(GOOD2));
}

#[test]
fn an_unsigned_commit_touching_the_node_directory_is_refused_and_nothing_moves() {
    let Some(fx) = Fx::new() else { return };
    let Some(k) = keys(&fx) else { return };
    pin(&fx, &[&k.k1]);
    let installed = fx.head();
    fx.commit_signed(&[(NODE, GOOD2)], None);
    let unsigned = fx.seed_head();
    let e = sync(&fx.config(), UID).unwrap_err();
    assert_eq!(refusal(&e), SignatureRefusal::Unsigned, "{e}");
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::ValidationFailed);
    assert_eq!(h.data["reason"], "commit_signature");
    assert_eq!(h.data["signature"], "unsigned");
    assert_eq!(h.data["target"], fx.policy_path().as_str());
    assert_eq!(h.data["dir"], DIR);
    assert_eq!(h.data["installed"], installed.as_str());
    assert_eq!(h.data["fetched"], unsigned.as_str());
    assert_eq!(h.data["commit"], unsigned.as_str());
    // The live policy and the clone are as they were.
    assert_eq!(fx.on_disk(), GOOD);
    assert_eq!(fx.head(), installed);
}

#[test]
fn a_commit_signed_by_a_key_the_node_does_not_pin_is_refused() {
    let Some(fx) = Fx::new() else { return };
    let Some(k) = keys(&fx) else { return };
    pin(&fx, &[&k.k1]);
    fx.commit_signed(&[(NODE, GOOD2)], Some(&k.k2));
    let e = sync(&fx.config(), UID).unwrap_err();
    assert_eq!(refusal(&e), SignatureRefusal::UnknownKey, "{e}");
    assert_eq!(HelperError::from(e).data["signature"], "unknown_key");
    assert_eq!(fx.on_disk(), GOOD);
}

/// Two keys pinned at once: either one endorses, so a key can be rotated
/// without a window in which nothing syncs.
#[test]
fn every_key_in_the_signers_file_endorses() {
    let Some(fx) = Fx::new() else { return };
    let Some(k) = keys(&fx) else { return };
    pin(&fx, &[&k.k1, &k.k2]);
    fx.commit_signed(&[(NODE, GOOD2)], Some(&k.k2));
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(GOOD2));
    fx.commit_signed(&[(NODE, GOOD)], Some(&k.k1));
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(GOOD));
    // The old key retired: its signature no longer endorses.
    pin(&fx, &[&k.k2]);
    fx.commit_signed(&[(NODE, GOOD2)], Some(&k.k1));
    let e = sync(&fx.config(), UID).unwrap_err();
    assert_eq!(refusal(&e), SignatureRefusal::UnknownKey, "{e}");
}

/// The controller's own commits (`changes/`, `baseline/`) are unsigned and
/// never touch a node directory: they pass, alone or on top of a signed one.
#[test]
fn unsigned_commits_outside_the_node_directory_pass() {
    let Some(fx) = Fx::new() else { return };
    let Some(k) = keys(&fx) else { return };
    pin(&fx, &[&k.k1]);
    fx.commit_signed(&[("changes/2026/entry.md", "x")], None);
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(GOOD));
    assert_eq!(fx.head(), fx.seed_head());
    fx.commit_signed(&[(NODE, GOOD2)], Some(&k.k1));
    fx.commit_signed(&[("baseline/node1/app.json", "{}")], None);
    fx.commit_signed(&[("config/nodes/node2/policy.yaml", GOOD)], None);
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(GOOD2));
    assert_eq!(fx.head(), fx.seed_head());
}

/// A merge that rewrites the node directory adds no non-merge commit with
/// that content, signed or not: refused, whoever signed the commits merged.
#[test]
fn an_unsigned_merge_that_rewrites_the_node_directory_is_refused() {
    let Some(fx) = Fx::new() else { return };
    let Some(k) = keys(&fx) else { return };
    pin(&fx, &[&k.k1]);
    let seed = fx.path("seed");
    git(&seed, &["checkout", "--quiet", "-b", "side"]);
    fx.commit_local(&[("changes/side.md", "x")], None);
    git(&seed, &["checkout", "--quiet", "master"]);
    fx.commit_signed(&[(NODE, GOOD2)], Some(&k.k1));
    git(
        &seed,
        &["merge", "--quiet", "--no-ff", "--no-commit", "side"],
    );
    std::fs::write(seed.join(NODE), format!("{GOOD2}# merged\n")).unwrap();
    git(&seed, &["add", "."]);
    commit_in(&seed, None, "merge");
    fx.push_seed();
    let e = sync(&fx.config(), UID).unwrap_err();
    assert!(
        matches!(
            &e,
            SyncError::Signature {
                refusal: SignatureRefusal::NoEndorsingCommit,
                commit: None,
                ..
            }
        ),
        "{e}"
    );
    let h = HelperError::from(e);
    assert_eq!(h.data["signature"], "no_endorsing_commit");
    assert!(h.data.get("commit").is_none(), "{:?}", h.data);
    assert_eq!(fx.on_disk(), GOOD);
}

/// A merge whose node directory is the one a signed commit it merges has is
/// endorsed by that commit.
#[test]
fn a_merge_bringing_a_signed_node_directory_passes() {
    let Some(fx) = Fx::new() else { return };
    let Some(k) = keys(&fx) else { return };
    pin(&fx, &[&k.k1]);
    let seed = fx.path("seed");
    git(&seed, &["checkout", "--quiet", "-b", "side"]);
    fx.commit_local(&[(NODE, GOOD2)], Some(&k.k1));
    git(&seed, &["checkout", "--quiet", "master"]);
    fx.commit_signed(&[("changes/main.md", "x")], None);
    git(
        &seed,
        &["merge", "--quiet", "--no-ff", "-m", "merge", "side"],
    );
    fx.push_seed();
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(GOOD2));
}

/// One unsigned commit does not block every later sync: a signed commit on
/// top that endorses the directory's new content repairs it.
#[test]
fn a_signed_fix_after_an_unsigned_change_is_installed() {
    let Some(fx) = Fx::new() else { return };
    let Some(k) = keys(&fx) else { return };
    pin(&fx, &[&k.k1]);
    fx.commit_signed(&[(NODE, GOOD2)], None);
    assert!(sync(&fx.config(), UID).is_err());
    let fixed = format!("{GOOD2}# reviewed\n");
    fx.commit_signed(&[(NODE, &fixed)], Some(&k.k1));
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(&fixed));
    assert_eq!(fx.on_disk(), fixed);
}

/// A signature endorses the directory it touches only: a signed commit for
/// another node does not endorse an unsigned change to this one.
#[test]
fn a_signed_commit_for_another_node_does_not_endorse_this_one() {
    let Some(fx) = Fx::new() else { return };
    let Some(k) = keys(&fx) else { return };
    pin(&fx, &[&k.k1]);
    fx.commit_signed(&[(NODE, GOOD2)], None);
    fx.commit_signed(&[("config/nodes/node2/policy.yaml", GOOD2)], Some(&k.k1));
    let e = sync(&fx.config(), UID).unwrap_err();
    assert_eq!(refusal(&e), SignatureRefusal::Unsigned, "{e}");
    assert_eq!(fx.on_disk(), GOOD);
}

/// A PGP signature is no signature here: only SSH signatures are verified.
#[test]
fn a_pgp_signature_counts_as_unsigned() {
    let Some(fx) = Fx::new() else { return };
    let Some(k) = keys(&fx) else { return };
    pin(&fx, &[&k.k1]);
    let seed = fx.path("seed");
    std::fs::write(seed.join(NODE), GOOD2).unwrap();
    git(&seed, &["add", "."]);
    let line = |args: &[&str]| {
        let out = git_fixture_io(GIT, &seed, args, b"");
        crate::line::strip_line_ending(std::str::from_utf8(&out).unwrap()).to_string()
    };
    let tree = line(&["write-tree"]);
    let parent = line(&["rev-parse", "HEAD"]);
    let object = format!(
        "tree {tree}\nparent {parent}\nauthor t <t@t> 1700000000 +0000\ncommitter t <t@t> 1700000000 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n iQEzBAABCAAdFiEEAAAAAAAAAAAAAAAAAAAAAAAAAAAFAmVlZWUACgkQAAAAAAAA\n =AAAA\n -----END PGP SIGNATURE-----\n\npgp signed\n"
    );
    let out = git_fixture_io(
        GIT,
        &seed,
        &["hash-object", "-t", "commit", "-w", "--stdin"],
        object.as_bytes(),
    );
    let id = crate::line::strip_line_ending(std::str::from_utf8(&out).unwrap()).to_string();
    git(&seed, &["update-ref", "refs/heads/master", &id]);
    fx.push_seed();
    let e = sync(&fx.config(), UID).unwrap_err();
    assert_eq!(refusal(&e), SignatureRefusal::NotSsh, "{e}");
    assert_eq!(HelperError::from(e).data["commit"], id.as_str());
    assert_eq!(fx.on_disk(), GOOD);
}

#[test]
fn without_a_signers_file_unsigned_commits_are_installed() {
    let Some(fx) = Fx::new() else { return };
    assert!(!fx.path("allowed_signers").exists());
    fx.commit_signed(&[(NODE, GOOD2)], None);
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(GOOD2));
}

/// The signers file is root's, not writable by anyone else, not a symlink,
/// and holds a key; otherwise nothing is fetched.
#[test]
fn an_unsafe_or_empty_signers_file_is_denied() {
    let Some(fx) = Fx::new() else { return };
    let Some(k) = keys(&fx) else { return };
    fx.commit_signed(&[(NODE, GOOD2)], Some(&k.k1));
    let path = fx.path("allowed_signers");
    let denied = |problem: fn(&SignersProblem) -> bool| {
        let e = sync(&fx.config(), UID).unwrap_err();
        assert!(
            matches!(&e, SyncError::Signers { problem: p, .. } if problem(p)),
            "{e}"
        );
        let h = HelperError::from(e);
        assert_eq!(h.kind, ErrorKind::Denied);
        assert_eq!(h.data["rule"], "config_signers");
        assert_eq!(h.data["target"], path.to_str().unwrap());
        // Nothing was fetched or installed.
        assert_eq!(fx.on_disk(), GOOD);
        assert!(!fx.path("clone/.git/FETCH_HEAD").exists());
    };

    std::fs::write(&path, "# no key yet\n\n   \n").unwrap();
    chmod(&path, 0o644);
    denied(|p| *p == SignersProblem::Empty);
    std::fs::write(&path, "").unwrap();
    denied(|p| *p == SignersProblem::Empty);

    pin(&fx, &[&k.k1]);
    for mode in [0o666, 0o646, 0o664] {
        chmod(&path, mode);
        denied(|p| matches!(p, SignersProblem::File(Problem::Writable { .. })));
    }
    chmod(&path, 0o644);

    std::fs::rename(&path, fx.path("real_signers")).unwrap();
    std::os::unix::fs::symlink(fx.path("real_signers"), &path).unwrap();
    denied(|p| *p == SignersProblem::File(Problem::Symlink));
    std::fs::remove_file(&path).unwrap();

    std::fs::create_dir(&path).unwrap();
    denied(|p| {
        matches!(
            p,
            SignersProblem::File(Problem::WrongKind {
                found: Kind::Dir,
                ..
            })
        )
    });
    std::fs::remove_dir(&path).unwrap();

    // Owned by another uid than the policy's owner (root in production).
    pin(&fx, &[&k.k1]);
    // The file itself as the anchor: no directory above it is checked (the
    // fixture's are ours, and would be refused first).
    let p = path.to_str().unwrap();
    let e = signers::load(p, own_uid() + 1, p).unwrap_err();
    assert!(
        matches!(
            e,
            SyncError::Signers {
                problem: SignersProblem::File(Problem::WrongOwner { .. }),
                ..
            }
        ),
        "{e}"
    );
    assert_eq!(HelperError::from(e).data["rule"], "config_signers");

    // Absent: off. Present and sound: on, and this commit is signed.
    assert!(
        signers::load(
            fx.path("none").to_str().unwrap(),
            own_uid(),
            &fx.config().credentials_anchor
        )
        .unwrap()
        .is_none()
    );
    assert_eq!(sync(&fx.config(), UID).unwrap().digest, digest(GOOD2));
}

/// Every directory above the signers file is checked, from the root down:
/// one that is missing turns verification off like a missing file, one that
/// exists must be the owner's, not group- or other-writable and not a
/// symlink, or the sync is denied before anything is fetched.
#[test]
fn a_directory_above_the_signers_file_must_be_trusted() {
    let Some(fx) = Fx::new() else { return };
    let Some(k) = keys(&fx) else { return };
    let mut cfg = fx.config();
    // Canonical, like the anchor, so the walk reaches the fixture's
    // directories (a raw temp path under a symlink would skip them all).
    let root = std::fs::canonicalize(fx.dir.path()).unwrap();
    assert_eq!(root.to_str().unwrap(), cfg.credentials_anchor);
    let dir = root.join("hlctrl");
    let path = dir.join("allowed_signers");
    cfg.signers = path.to_str().unwrap().to_string();

    // The directory is missing: verification off, an unsigned commit installs.
    fx.commit_signed(&[(NODE, GOOD2)], None);
    assert_eq!(sync(&cfg, UID).unwrap().digest, digest(GOOD2));

    std::fs::create_dir(&dir).unwrap();
    chmod(&dir, 0o755);
    pin(&fx, &[&k.k1]);
    std::fs::rename(fx.path("allowed_signers"), &path).unwrap();
    fx.commit_signed(&[(NODE, GOOD)], Some(&k.k1));

    let denied = |problem: fn(&Problem) -> bool| {
        let e = sync(&cfg, UID).unwrap_err();
        assert!(
            matches!(
                &e,
                SyncError::Signers {
                    problem: SignersProblem::Directory { dir: d, problem: p },
                    ..
                } if d == dir.to_str().unwrap() && problem(p)
            ),
            "{e}"
        );
        let h = HelperError::from(e);
        assert_eq!(h.kind, ErrorKind::Denied);
        assert_eq!(h.data["rule"], "config_signers");
        assert_eq!(h.data["target"], path.to_str().unwrap());
        // Nothing was installed.
        assert_eq!(fx.on_disk(), GOOD2);
    };
    for mode in [0o775, 0o757, 0o777] {
        chmod(&dir, mode);
        denied(|p| matches!(p, Problem::Writable { .. }));
    }
    chmod(&dir, 0o755);

    // A symlink in its place, to a directory that would pass.
    let real = root.join("hlctrl-real");
    std::fs::rename(&dir, &real).unwrap();
    std::os::unix::fs::symlink(&real, &dir).unwrap();
    denied(|p| *p == Problem::Symlink);
    std::fs::remove_file(&dir).unwrap();
    std::fs::rename(&real, &dir).unwrap();

    // Trusted all the way down: verification on, the signed commit installs.
    assert_eq!(sync(&cfg, UID).unwrap().digest, digest(GOOD));

    // An unsigned commit on top is refused, so the pin really is in force.
    fx.commit_signed(&[(NODE, GOOD2)], None);
    assert!(matches!(
        sync(&cfg, UID).unwrap_err(),
        SyncError::Signature { .. }
    ));
}

#[test]
fn without_ssh_keygen_a_node_that_pins_signers_cannot_sync() {
    let Some(fx) = Fx::new() else { return };
    let Some(k) = keys(&fx) else { return };
    pin(&fx, &[&k.k1]);
    fx.commit_signed(&[(NODE, GOOD2)], Some(&k.k1));
    let mut cfg = fx.config();
    cfg.programs = Arc::new(Programs::for_tests(
        Platform::Debian,
        &[(Program::Git, GIT)],
    ));
    let h = HelperError::from(sync(&cfg, UID).unwrap_err());
    assert_eq!(h.kind, ErrorKind::Unavailable);
    assert_eq!(h.data["feature"], "ssh-keygen");
    assert_eq!(fx.on_disk(), GOOD);
    // Without the file the node does not need it.
    std::fs::remove_file(fx.path("allowed_signers")).unwrap();
    assert_eq!(sync(&cfg, UID).unwrap().digest, digest(GOOD2));
}

// ---------------------------------------------------------------------------
// The signature as git splits it
// ---------------------------------------------------------------------------

#[test]
fn the_signature_header_is_split_as_git_splits_it() {
    let raw = b"tree t\nparent p\nauthor a\ncommitter c\ngpgsig -----BEGIN SSH SIGNATURE-----\n AAAA\n BBBB\n -----END SSH SIGNATURE-----\ngpgsig-sha256 -----BEGIN SSH SIGNATURE-----\n CCCC\n -----END SSH SIGNATURE-----\nmergetag x\n more\n\nmessage\ngpgsig in the body\n second\n";
    let s = split_signed(raw, b"gpgsig").unwrap();
    assert_eq!(
        s.signature,
        b"-----BEGIN SSH SIGNATURE-----\nAAAA\nBBBB\n-----END SSH SIGNATURE-----\n"
    );
    // Every gpgsig* header is out of the payload; other headers, their
    // continuation lines and the whole message stay.
    assert_eq!(
        s.payload,
        b"tree t\nparent p\nauthor a\ncommitter c\nmergetag x\n more\n\nmessage\ngpgsig in the body\n second\n"
    );
    // In a SHA-256 repository the other header is the signature.
    let s = split_signed(raw, b"gpgsig-sha256").unwrap();
    assert_eq!(
        s.signature,
        b"-----BEGIN SSH SIGNATURE-----\nCCCC\n-----END SSH SIGNATURE-----\n"
    );
    assert_eq!(
        s.payload,
        b"tree t\nparent p\nauthor a\ncommitter c\nmergetag x\n more\n\nmessage\ngpgsig in the body\n second\n"
    );
    // No header: unsigned, even with a `gpgsig` line in the message.
    assert_eq!(
        split_signed(b"tree t\nauthor a\n\ngpgsig x\n y\n", b"gpgsig"),
        None
    );
    // `gpgsigx` is not the header.
    assert_eq!(split_signed(b"tree t\ngpgsigx y\n\nm\n", b"gpgsig"), None);
}

#[test]
fn the_node_directory_is_the_policy_files_directory_in_the_clone() {
    assert_eq!(
        NodeDir::of_policy("/state/nodes/h1/policy.yaml", "/state").unwrap(),
        NodeDir::for_test(Some("nodes/h1"))
    );
    assert_eq!(
        NodeDir::of_policy("/state/policy.yaml", "/state").unwrap(),
        NodeDir::for_test(None)
    );
    assert!(matches!(
        NodeDir::of_policy("/elsewhere/policy.yaml", "/state"),
        Err(SyncError::NotAClone { .. })
    ));
}

// ---------------------------------------------------------------------------
// Argv shapes
// ---------------------------------------------------------------------------

/// The argv of `cmd` after the four fixed `-c` settings and the credential
/// helper pair every git child of the sync carries.
fn after_git_prefix(cmd: &Cmd<'_>) -> Vec<String> {
    let argv = cmd.summary().0;
    assert_eq!(
        argv[..6],
        [
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "credential.helper=",
        ]
    );
    assert_eq!(argv[6], "-c");
    argv[8..].to_vec()
}

#[test]
fn every_signature_child_carries_its_fixed_flags() {
    let progs = Programs::for_tests(
        Platform::Debian,
        &[(Program::Git, "/bin/sh"), (Program::SshKeygen, "/bin/sh")],
    );
    let git = progs.get(Program::Git).unwrap();
    let keygen = progs.get(Program::SshKeygen).unwrap();
    let root = fixed::open_nofollow("/", OFlags::RDONLY | OFlags::DIRECTORY).unwrap();
    let helper = CredentialHelper::for_file("/bin/sh", CONFIG_CREDENTIALS_PATH).unwrap();
    let installed = ObjectId::parse(&"a".repeat(40)).unwrap();
    let fetched = ObjectId::parse(&"b".repeat(40)).unwrap();
    let dir = NodeDir::for_test(Some("nodes/h1"));

    let cmd = signers::tree_id_cmd(git, root.as_fd(), &helper, &fetched, &dir).unwrap();
    assert_eq!(
        after_git_prefix(&cmd),
        [
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{fetched}:nodes/h1")
        ]
    );
    let cmd = signers::tree_id_cmd(
        git,
        root.as_fd(),
        &helper,
        &fetched,
        &NodeDir::for_test(None),
    )
    .unwrap();
    assert_eq!(after_git_prefix(&cmd)[3], format!("{fetched}^{{tree}}"));

    let cmd = signers::rev_list_cmd(git, root.as_fd(), &helper, Some(&installed), &fetched, &dir)
        .unwrap();
    assert_eq!(
        after_git_prefix(&cmd),
        [
            "--literal-pathspecs",
            "rev-list",
            "--no-merges",
            "--full-history",
            &format!("{installed}..{fetched}"),
            "--",
            "nodes/h1/",
        ]
    );
    // At a first clone: every ancestor of the fetched commit.
    let cmd = signers::rev_list_cmd(git, root.as_fd(), &helper, None, &fetched, &dir).unwrap();
    assert_eq!(
        after_git_prefix(&cmd)[4..],
        [fetched.as_str(), "--", "nodes/h1/"]
    );

    let cmd = signers::cat_commit_cmd(git, root.as_fd(), &helper, &fetched).unwrap();
    assert_eq!(
        after_git_prefix(&cmd),
        ["cat-file", "commit", fetched.as_str()]
    );
    for pair in crate::exec::cmd::GIT_ENV {
        assert!(cmd.environment().contains(&pair), "{pair:?}");
    }

    // ssh-keygen: the signers file and the signature by fd, namespace git,
    // and nothing in the environment but the base.
    let signers_fd = fixed::open_nofollow("/dev/null", OFlags::RDONLY).unwrap();
    let sig_fd = fixed::open_nofollow("/dev/null", OFlags::RDONLY).unwrap();
    let (s, g) = (
        format!("/proc/self/fd/{}", signers_fd.as_raw_fd()),
        format!("/proc/self/fd/{}", sig_fd.as_raw_fd()),
    );
    let cmd = signers::find_principals_cmd(keygen, signers_fd.as_fd(), sig_fd.as_fd()).unwrap();
    assert_eq!(
        cmd.summary().0,
        ["-Y", "find-principals", "-f", s.as_str(), "-s", g.as_str()]
    );
    let principal = Principal::for_test("admin@example.test");
    let cmd = signers::verify_cmd(keygen, signers_fd.as_fd(), sig_fd.as_fd(), &principal).unwrap();
    assert_eq!(
        cmd.summary().0,
        [
            "-Y",
            "verify",
            "-f",
            s.as_str(),
            "-I",
            "admin@example.test",
            "-n",
            "git",
            "-s",
            g.as_str()
        ]
    );
    assert_eq!(
        cmd.environment(),
        crate::exec::cmd::base_env(Program::SshKeygen, Platform::Debian)
    );
    assert_eq!(
        cmd.environment(),
        [
            ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
            ("LANG", "C.UTF-8"),
            ("HOME", "/root")
        ]
    );
}
