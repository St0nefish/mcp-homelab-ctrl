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
fn the_command_is_a_readonly_snapshot_pass_over_a_private_directory() {
    let fx = Fx::new("exit 0");
    let scratch = fx.scratch("[a]\n");
    let cmd = command(&fx.programs, &scratch).unwrap();
    let argv = cmd.summary().0;
    let n = scratch.dir.as_fd().as_raw_fd();
    let _ = n;
    assert_eq!(argv.len(), 8, "{argv:?}");
    assert_eq!(argv[0], "--configdir");
    assert!(argv[1].starts_with("/proc/self/fd/"), "{argv:?}");
    assert_eq!(argv[2], "--cache-dir");
    assert_eq!(argv[3], format!("{}/cache", argv[1]));
    assert_eq!(argv[4], "--run-dir");
    assert_eq!(argv[5], format!("{}/run", argv[1]));
    // The action flag keeps sanoid out of its `--cron` default, and
    // `--readonly` keeps it from taking a snapshot or running a script.
    assert_eq!(argv[6..], ["--take-snapshots", "--readonly"]);
}

use std::os::fd::AsRawFd as _;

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
    assert_eq!(e.kind, ErrorKind::ValidationFailed);
    assert_eq!(e.data_str("reason"), Some("sanoid_check"));
    assert_eq!(e.data["exit_code"], 255);
    assert!(
        e.data_str("output").unwrap().contains("hourlyy"),
        "{:?}",
        e.data
    );
    assert_eq!(e.data["argv"][0], "--configdir");
    assert_eq!(e.data["argv"][6], "--take-snapshots");
    assert_eq!(e.data["argv"][7], "--readonly");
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
