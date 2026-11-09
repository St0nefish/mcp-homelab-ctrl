#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]

use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::proto::ops::Platform;

struct Fx {
    dir: tempfile::TempDir,
    programs: Programs,
}

impl Fx {
    /// A fake `sanoid` running `body` (a `/bin/sh` script), and a private
    /// runtime directory.
    fn new(body: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("run")).unwrap();
        std::fs::set_permissions(
            dir.path().join("run"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let bin = dir.path().join("sanoid");
        crate::exec::testing::write_script(&bin, &format!("#!/bin/sh\n{body}\n"));
        let programs = Programs::for_tests(
            Platform::Debian,
            &[(Program::Sanoid, bin.to_str().unwrap())],
        );
        Self { dir, programs }
    }

    fn base(&self) -> std::path::PathBuf {
        self.dir.path().join("run")
    }

    fn scratch(&self, conf: &str) -> Scratch {
        Scratch::create(&self.base(), conf.as_bytes(), b"[template_default]\n").unwrap()
    }

    fn leftovers(&self) -> usize {
        std::fs::read_dir(self.base()).unwrap().count()
    }
}

fn limits() -> CaptureLimits {
    CaptureLimits {
        timeout: std::time::Duration::from_secs(20),
        kill_grace: std::time::Duration::from_millis(200),
        drain_grace: std::time::Duration::from_millis(200),
        ..CaptureLimits::default()
    }
}

#[test]
fn the_command_is_a_readonly_init_only_run_over_a_private_directory() {
    let fx = Fx::new("exit 0");
    let scratch = fx.scratch("[a]\n");
    let cmd = command(&fx.programs, &scratch).unwrap();
    let argv = cmd.summary().0;
    let n = scratch.dir.as_fd().as_raw_fd();
    let _ = n;
    assert_eq!(argv.len(), 7, "{argv:?}");
    assert_eq!(argv[0], "--configdir");
    assert!(argv[1].starts_with("/proc/self/fd/"), "{argv:?}");
    assert_eq!(argv[2], "--cache-dir");
    assert_eq!(argv[3], format!("{}/cache", argv[1]));
    assert_eq!(argv[4], "--run-dir");
    assert_eq!(argv[5], format!("{}/run", argv[1]));
    // No action flag: sanoid only parses and checks the configuration and
    // lists no snapshot. `--readonly` is the fourth option, which keeps it
    // out of its `--cron` default, and takes no snapshot on its own.
    assert_eq!(argv[6..], ["--readonly"]);
    for action in [
        "--take-snapshots",
        "--prune-snapshots",
        "--cron",
        "--force-update",
    ] {
        assert!(!argv.contains(&action.to_string()), "{argv:?}");
    }
}

use std::os::fd::AsRawFd as _;

#[test]
fn the_version_is_read_from_getopt_longs_line() {
    for (out, want) in [
        ("/usr/sbin/sanoid version 2.3.0\n", Some((2, 3, 0))),
        ("sanoid version 2.1.0\r\n", Some((2, 1, 0))),
        ("sanoid version 2.0.3", Some((2, 0, 3))),
        ("sanoid version 2.3.0-rc1\n", Some((2, 3, 0))),
        ("sanoid version 10.0.1\n", Some((10, 0, 1))),
        ("", None),
        ("sanoid version\n", None),
        ("sanoid version two\n", None),
        ("sanoid 2.3.0\n", None),
        ("sanoid version 2.3\n", None),
    ] {
        assert_eq!(parse_version(out), want, "{out:?}");
    }
}

#[test]
fn a_sanoid_older_than_2_1_0_or_unreadable_is_refused() {
    for (body, reason) in [
        ("echo 'sanoid version 2.0.3'", "sanoid_too_old"),
        ("echo 'sanoid version 1.9.9'", "sanoid_too_old"),
        ("echo 'who knows'", "sanoid_version_unknown"),
        ("exit 3", "sanoid_version_unknown"),
    ] {
        let fx = Fx::new(body);
        let e = require_version(&fx.programs, &limits()).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Unavailable, "{body}");
        assert_eq!(e.data_str("reason"), Some(reason), "{body}");
        assert_eq!(e.data_str("minimum"), Some("2.1.0"), "{body}");
        assert!(e.message.contains("2.1.0"), "{}", e.message);
    }
    for ok in ["2.1.0", "2.2.0", "2.3.0"] {
        let fx = Fx::new(&format!("echo 'sanoid version {ok}'"));
        require_version(&fx.programs, &limits()).unwrap();
    }
}

#[test]
fn leftover_scratch_directories_are_swept_but_nothing_else() {
    let fx = Fx::new("exit 0");
    let stale = fx.base().join("sanoid-0123456789abcdef");
    std::fs::create_dir_all(stale.join("cache/deep")).unwrap();
    std::fs::write(stale.join("cache/deep/f"), b"x").unwrap();
    // Not ours to remove: wrong name shape, a plain file, a symlink.
    let other = fx.base().join("sanoid-notahexname");
    std::fs::create_dir(&other).unwrap();
    let plain = fx.base().join("sanoid-fedcba9876543210");
    std::fs::write(&plain, b"x").unwrap();
    let target = fx.dir.path().join("target");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("keep"), b"x").unwrap();
    let link = fx.base().join("sanoid-aaaaaaaaaaaaaaaa");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let scratch = fx.scratch("[a]\n");
    assert!(!stale.exists());
    assert!(other.exists() && plain.exists());
    assert!(link.symlink_metadata().is_ok());
    assert!(target.join("keep").exists());
    drop(scratch);
}

#[test]
fn sanoid_sees_the_candidate_and_the_defaults_in_its_configdir() {
    // Exit 0 only when the files it was pointed at are the candidate and the
    // copied defaults, and its cache and run directories are under that
    // directory too.
    let fx = Fx::new(
        r#"
[ "$1" = --configdir ] || exit 10
grep -q '^\[candidate\]' "$2/sanoid.conf" || exit 11
grep -q 'template_default' "$2/sanoid.defaults.conf" || exit 12
[ "$3" = --cache-dir ] && [ "$5" = --run-dir ] || exit 13
mkdir -p "$4" "$6" && touch "$4/snapshots.txt" "$6/lock"
"#,
    );
    let scratch = fx.scratch("[candidate]\nautosnap = no\n");
    run(&fx.programs, &scratch, &limits()).unwrap();
    drop(scratch);
    // Everything, including what sanoid created, is gone.
    assert_eq!(fx.leftovers(), 0);
}

#[test]
fn a_rejected_candidate_is_a_structured_validation_failure() {
    let fx = Fx::new(
        r#"
echo "FATAL ERROR: I don't understand the setting hourlyy you've set in [a]." >&2
exit 255
"#,
    );
    let scratch = fx.scratch("[a]\nhourlyy = 3\n");
    let e = run(&fx.programs, &scratch, &limits()).unwrap_err();
    assert_eq!(e.kind, ErrorKind::CommandFailed);
    assert_eq!(e.data_str("reason"), Some("sanoid_check"));
    assert_eq!(e.data["exit_code"], 255);
    assert!(
        e.data_str("stderr").unwrap().contains("hourlyy"),
        "{:?}",
        e.data
    );
    assert_eq!(e.data["argv"][0], "--configdir");
    assert_eq!(e.data["argv"][6], "--readonly");
    assert!(e.data["argv"].get(7).is_none(), "{:?}", e.data);
}

#[test]
fn without_sanoid_the_check_is_unavailable() {
    let fx = Fx::new("exit 0");
    let none = Programs::none(Platform::Debian);
    let scratch = fx.scratch("[a]\n");
    let e = run(&none, &scratch, &limits()).unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unavailable);
    assert_eq!(e.data_str("program"), Some("sanoid"));
}

#[test]
fn a_scratch_directory_is_refused_in_a_shared_base() {
    let fx = Fx::new("exit 0");
    std::fs::set_permissions(fx.base(), std::fs::Permissions::from_mode(0o755)).unwrap();
    let e = Scratch::create(&fx.base(), b"", b"").err().unwrap();
    assert_eq!(e.kind, ErrorKind::Internal);
    assert_eq!(e.data_str("reason"), Some("runtime_dir"));
}

#[test]
fn the_check_takes_no_action_so_it_stays_inside_a_short_timeout() {
    // A fake sanoid that would outlast the limit on any action that lists
    // snapshots (as a real one does on a node with many of them) and accepts
    // only the init-only form.
    let fx = Fx::new(
        r#"
for a in "$@"; do
  case "$a" in
    --take-snapshots|--prune-snapshots|--cron|--force-update|--monitor-*) sleep 30 ;;
  esac
done
[ "$7" = --readonly ] && [ "$#" -eq 7 ] || exit 9
"#,
    );
    let scratch = fx.scratch("[a]\nautosnap = yes\n");
    let short = CaptureLimits {
        timeout: std::time::Duration::from_secs(5),
        ..limits()
    };
    let started = std::time::Instant::now();
    run(&fx.programs, &scratch, &short).unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}
