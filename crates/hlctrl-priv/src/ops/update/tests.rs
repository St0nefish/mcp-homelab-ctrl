//! `helper.update` and `helper.update_status` against fixture programs: a
//! fake `curl` that serves files from the fixture directory (no network),
//! a fake `systemctl`, and a release that is a signed `/bin/sh` script.

#![allow(
    clippy::disallowed_methods,
    reason = "test fixtures are built with plain paths in a tempdir"
)]

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};

use super::*;
use crate::exec::testing::write_script;
use crate::policy::schema::UpdateSection;

const OLD: &str = "1.0.0";
const NEW: &str = "2.0.0";
const POLICY: &str = "/etc/hlctrl/policy.yaml";
const RELEASES: &str = "https://github.com/example-org/hlctrl/releases/download";
/// Where the fake curl redirects a GitHub download to, when `srv/location` holds it.
const ASSET_HOST: &str =
    "https://release-assets.githubusercontent.com/github-production-release-asset/1";
const INSTALLED_BYTES: &[u8] = b"#!/bin/sh\necho 'hlctrl-priv 1.0.0'\n";

fn own_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn v(s: &str) -> HelperVersion {
    HelperVersion::parse(s).unwrap()
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn section_for(key: &[u8; 32]) -> Update {
    section_at(RELEASES, key)
}

fn section_at(releases_url: &str, key: &[u8; 32]) -> Update {
    Update::from_section(&UpdateSection {
        releases_url: releases_url.into(),
        public_key: base64::engine::general_purpose::STANDARD.encode(key),
        channel: UpdateChannel::Release,
    })
    .unwrap()
}

/// A release: `--version` prints `hlctrl-priv <version>`; `check-policy`
/// accepts [`POLICY`] only. Running it at all leaves `marker`.
fn release(version: &str, marker: &str) -> Vec<u8> {
    format!(
        "#!/bin/sh\n: > '{marker}'\ncase \"$1\" in\n--version) echo 'hlctrl-priv {version}' ;;\ncheck-policy) [ \"$2\" = '{POLICY}' ] || {{ echo 'policy refused: nope' >&2; exit 1; }} ;;\n*) exit 2 ;;\nesac\n"
    )
    .into_bytes()
}

struct Fx {
    dir: tempfile::TempDir,
    tmp_root: String,
}

impl Fx {
    /// `bin/hlctrl-priv` (0755, the installed binary) in `bin/` (0755);
    /// `srv/` holds what the fake curl serves.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let fx = Fx {
            tmp_root: std::fs::canonicalize(std::env::temp_dir())
                .unwrap()
                .to_str()
                .unwrap()
                .to_string(),
            dir,
        };
        for d in ["bin", "srv", "tools", "calls"] {
            std::fs::create_dir(fx.path(d)).unwrap();
            fx.chmod(d, 0o755);
        }
        std::fs::write(fx.path("bin/hlctrl-priv"), INSTALLED_BYTES).unwrap();
        fx.chmod("bin/hlctrl-priv", 0o755);
        fx
    }

    fn path(&self, rel: &str) -> String {
        self.dir.path().join(rel).to_str().unwrap().to_string()
    }

    fn chmod(&self, rel: &str, mode: u32) {
        std::fs::set_permissions(self.path(rel), std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn exists(&self, rel: &str) -> bool {
        std::fs::symlink_metadata(self.path(rel)).is_ok()
    }

    fn read(&self, rel: &str) -> Vec<u8> {
        std::fs::read(self.path(rel)).unwrap()
    }

    fn installed(&self) -> InstalledBinary {
        let m = std::fs::metadata(self.path("bin/hlctrl-priv")).unwrap();
        InstalledBinary::at(&self.path("bin/hlctrl-priv"), (m.dev(), m.ino())).unwrap()
    }

    /// Serve `binary` and `sig` as the release and its signature.
    fn serve(&self, binary: &[u8], sig: &[u8]) {
        std::fs::write(self.path("srv/release"), binary).unwrap();
        std::fs::write(self.path("srv/release.sig"), sig).unwrap();
    }

    /// Serve `binary` signed with `key`.
    fn serve_signed(&self, binary: &[u8], key: &SigningKey) {
        self.serve(binary, &key.sign(binary).to_bytes());
    }

    /// Redirect downloads to `<location>/<asset>?<signed query>`, as GitHub
    /// does, until the request is for that location.
    fn redirect_to(&self, location: &str) {
        std::fs::write(self.path("srv/location"), location).unwrap();
    }

    /// A fake curl: logs its argv (one element per line) to a file of its
    /// own in `calls/` (its writes are under the download's file-size limit,
    /// so one shared log would outgrow it), and the config file it is given to `curl.config`. With a
    /// `srv/location` the URL does not start with, it answers `302` and that
    /// location (curl's `%{http_code} %{redirect_url}`) with an empty body;
    /// otherwise it writes the served file to `--output`, prints `status`
    /// and an empty redirect target, and exits `exit`.
    fn curl(&self, status: &str, exit: i32) -> String {
        let path = self.path("tools/curl");
        write_script(
            std::path::Path::new(&path),
            &format!(
                r#"#!/bin/sh
n=$(ls '{calls}' | wc -l)
printf '%s\n' "$@" > '{calls}'/"$(printf '%04d' "$n")"
out=; cfg=; url=; prev=
for a in "$@"; do
  case "$prev" in
    --output) out="$a" ;;
    --config) cfg="$a" ;;
  esac
  prev="$a"
  url="$a"
done
[ -n "$cfg" ] && cat "$cfg" >> '{config}'
if [ -f '{srv}/location' ]; then
  loc=$(cat '{srv}/location')
  case "$url" in
    "$loc"/*) ;;
    *)
      : > "$out" || exit 23
      printf '302 %s/%s?sp=r&sig=a%%2Bb%%3D' "$loc" "${{url##*/}}"
      exit 0
      ;;
  esac
fi
case "$url" in
  *.sig | *.sig\?*) src='{srv}/release.sig' ;;
  *) src='{srv}/release' ;;
esac
cat "$src" > "$out" || exit 23
printf '%s ' '{status}'
exit {exit}
"#,
                calls = self.path("calls"),
                config = self.path("curl.config"),
                srv = self.path("srv"),
            ),
        );
        path
    }

    fn cfg(&self, programs: Programs, update: Option<Update>) -> UpdateConfig {
        UpdateConfig {
            programs: Arc::new(programs),
            update,
            installed_version: OLD.into(),
            arch: SUPPORTED_ARCH,
            binary: Ok(self.installed()),
            policy_path: POLICY.into(),
            token_path: self.path("token"),
            token_anchor: self.dir.path().to_str().unwrap().to_string(),
            // A lock fd held by a child another test thread forked is not
            // released until that child execs: wait it out.
            lock_wait: Duration::from_secs(5),
            trust: StagingTrust::for_tests(own_uid(), vec![self.tmp_root.clone()]),
        }
    }

    /// The Debian config with the fake curl answering `status`/`exit`.
    fn debian(&self, key: &SigningKey, status: &str, exit: i32) -> UpdateConfig {
        let curl = self.curl(status, exit);
        self.cfg(
            Programs::for_tests(Platform::Debian, &[(Program::Curl, curl.as_str())]),
            Some(section_for(&key.verifying_key().to_bytes())),
        )
    }

    /// The curl invocations logged, in order, each as its argv.
    fn curl_calls(&self) -> Vec<Vec<String>> {
        let mut files: Vec<_> = std::fs::read_dir(self.path("calls"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        files.sort();
        files
            .iter()
            .map(|f| {
                let text = std::fs::read_to_string(f).unwrap();
                text.lines().map(str::to_string).collect()
            })
            .collect()
    }

    /// Forget the curl invocations logged so far.
    fn clear_calls(&self) {
        std::fs::remove_dir_all(self.path("calls")).unwrap();
        std::fs::create_dir(self.path("calls")).unwrap();
    }

    /// Nothing staged is left, and the installed binary is untouched.
    fn assert_untouched(&self) {
        assert_eq!(self.read("bin/hlctrl-priv"), INSTALLED_BYTES);
        for left in [
            "bin/hlctrl-priv.new",
            "bin/hlctrl-priv.new.sig",
            "bin/hlctrl-priv.prev",
        ] {
            assert!(!self.exists(left), "{left} was left behind");
        }
    }
}

/// The fixture sits under the temp directory; its ancestors must pass the
/// staged-program rules for the install tests to say anything.
fn usable(fx: &Fx) -> bool {
    let m = std::fs::metadata(fx.path("bin/hlctrl-priv")).unwrap();
    match ResolvedProgram::staged(
        &fx.path("bin/hlctrl-priv"),
        Platform::Debian,
        (m.dev(), m.ino()),
        &StagingTrust::for_tests(own_uid(), vec![fx.tmp_root.clone()]),
    ) {
        Ok(_) => true,
        Err(e) => {
            crate::test_require::skip(format!("the temp directory's ancestors fail §6.5 ({e})"));
            false
        }
    }
}

fn fixture() -> Option<Fx> {
    let fx = Fx::new();
    usable(&fx).then_some(fx)
}

// ---------------------------------------------------------------------------
// Debian: install
// ---------------------------------------------------------------------------

#[test]
fn installs_a_verified_release_and_keeps_the_previous_binary() {
    let Some(fx) = fixture() else { return };
    let key = signing_key(7);
    let marker = fx.path("ran");
    let new = release(NEW, &marker);
    fx.serve_signed(&new, &key);
    let cfg = fx.debian(&key, "200", 0);

    let r = update(&cfg, &v(NEW)).unwrap();
    assert_eq!(
        r,
        HelperUpdateResult {
            platform: Platform::Debian,
            action: UpdateAction::Installed,
            from: OLD.into(),
            to: NEW.into(),
        }
    );
    assert_eq!(fx.read("bin/hlctrl-priv"), new);
    assert_eq!(fx.read("bin/hlctrl-priv.prev"), INSTALLED_BYTES);
    for f in ["bin/hlctrl-priv", "bin/hlctrl-priv.prev"] {
        let m = std::fs::metadata(fx.path(f)).unwrap();
        assert_eq!(m.mode() & 0o7777, 0o755, "{f}");
        assert_eq!(m.uid(), own_uid(), "{f}");
    }
    assert!(!fx.exists("bin/hlctrl-priv.new"));
    assert!(!fx.exists("bin/hlctrl-priv.new.sig"));
    // The release ran (--version, check-policy) before it was installed.
    assert!(std::path::Path::new(&marker).exists());

    // Two downloads, the binary then its signature, with the fixed flags.
    let calls = fx.curl_calls();
    assert_eq!(calls.len(), 2);
    let url = format!("{RELEASES}/v{NEW}/hlctrl-priv-x86_64-unknown-linux-musl");
    for (call, want) in calls.iter().zip([url.clone(), format!("{url}.sig")]) {
        assert_eq!(call[0], "--disable", "{call:?}");
        assert_eq!(call.last().unwrap(), &want);
        assert_eq!(call[call.len() - 2], "--", "{call:?}");
        let has = |pair: [&str; 2]| call.windows(2).any(|w| w == pair);
        assert!(has(["--proto", "=https"]), "{call:?}");
        assert!(has(["--max-redirs", "0"]), "{call:?}");
        assert!(call.iter().any(|a| a == "--globoff"), "{call:?}");
        assert!(call.iter().any(|a| a == "--fail"), "{call:?}");
        assert!(!call.iter().any(|a| a == "--location"), "{call:?}");
        // No token file: no config, anonymous.
        assert!(!call.iter().any(|a| a == "--config"), "{call:?}");
    }
    assert!(
        calls[0]
            .windows(2)
            .any(|w| w == ["--max-filesize", "67108864"])
    );
    assert!(calls[1].windows(2).any(|w| w == ["--max-filesize", "1024"]));
}

#[test]
fn a_stale_staged_file_is_replaced() {
    let Some(fx) = fixture() else { return };
    let key = signing_key(7);
    let new = release(NEW, &fx.path("ran"));
    fx.serve_signed(&new, &key);
    std::fs::write(fx.path("bin/hlctrl-priv.new"), b"left by a crash").unwrap();
    std::fs::write(fx.path("bin/hlctrl-priv.new.sig"), b"left by a crash").unwrap();
    std::fs::write(fx.path("bin/hlctrl-priv.prev"), b"an older one").unwrap();
    update(&fx.debian(&key, "200", 0), &v(NEW)).unwrap();
    assert_eq!(fx.read("bin/hlctrl-priv"), new);
    assert_eq!(fx.read("bin/hlctrl-priv.prev"), INSTALLED_BYTES);
    assert!(!fx.exists("bin/hlctrl-priv.new"));
}

/// Each bad signature is refused before the staged file ever runs, and
/// leaves nothing behind.
#[test]
fn a_bad_signature_is_refused_before_anything_runs() {
    let Some(fx) = fixture() else { return };
    let key = signing_key(7);
    let marker = fx.path("ran");
    let new = release(NEW, &marker);
    let good = key.sign(&new).to_bytes();
    let mut flipped = new.clone();
    *flipped.last_mut().unwrap() ^= 1;
    let cases: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
        ("truncated", new.clone(), good[..63].to_vec()),
        ("too long", new.clone(), [&good[..], &[0]].concat()),
        ("empty", new.clone(), Vec::new()),
        (
            "wrong key",
            new.clone(),
            signing_key(8).sign(&new).to_bytes().to_vec(),
        ),
        ("flipped binary byte", flipped, good.to_vec()),
        (
            "other bytes",
            new.clone(),
            key.sign(b"another file").to_bytes().to_vec(),
        ),
    ];
    for (what, binary, sig) in cases {
        fx.serve(&binary, &sig);
        fx.clear_calls();
        let e = update(&fx.debian(&key, "200", 0), &v(NEW)).unwrap_err();
        assert!(matches!(e, UpdateError::Signature { .. }), "{what}: {e}");
        let h = HelperError::from(e);
        assert_eq!(h.kind, ErrorKind::ValidationFailed, "{what}");
        assert_eq!(h.data_str("reason"), Some("signature"), "{what}");
        assert!(!std::path::Path::new(&marker).exists(), "{what}: it ran");
        fx.assert_untouched();
    }
}

#[test]
fn a_release_reporting_another_version_is_refused() {
    let Some(fx) = fixture() else { return };
    let key = signing_key(7);
    fx.serve_signed(&release("2.0.1", &fx.path("ran")), &key);
    let e = update(&fx.debian(&key, "200", 0), &v(NEW)).unwrap_err();
    assert!(
        matches!(&e, UpdateError::VersionMismatch { expected, found }
            if expected == "hlctrl-priv 2.0.0" && found.starts_with("hlctrl-priv 2.0.1")),
        "{e}"
    );
    assert_eq!(HelperError::from(e).data_str("reason"), Some("version"));
    fx.assert_untouched();
}

#[test]
fn a_release_refusing_the_policy_is_not_installed() {
    let Some(fx) = fixture() else { return };
    let key = signing_key(7);
    fx.serve_signed(&release(NEW, &fx.path("ran")), &key);
    let mut cfg = fx.debian(&key, "200", 0);
    cfg.policy_path = "/etc/hlctrl/other.yaml".into();
    let e = update(&cfg, &v(NEW)).unwrap_err();
    assert!(matches!(e, UpdateError::PolicyRefused { .. }), "{e}");
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::ValidationFailed);
    assert_eq!(h.data_str("reason"), Some("policy"));
    assert!(
        h.data_str("stderr")
            .unwrap()
            .contains("policy refused: nope")
    );
    fx.assert_untouched();
}

/// The size cap does not depend on the program honouring `--max-filesize`:
/// the fake curl ignores it, and the kernel's file-size limit still ends the
/// write, so the run fails as curl's own failure, not at the later size check.
#[test]
fn a_body_past_the_cap_is_stopped_while_it_is_written() {
    let Some(fx) = fixture() else { return };
    let key = signing_key(7);
    let big = vec![0u8; usize::try_from(BINARY_MAX).unwrap() + 1];
    fx.serve(&big, &[0u8; 64]);
    let e = update(&fx.debian(&key, "200", 0), &v(NEW)).unwrap_err();
    assert!(
        matches!(
            &e,
            UpdateError::Exec(ExecError::Failed {
                program: Program::Curl,
                ..
            })
        ),
        "{e}"
    );
    fx.assert_untouched();
}

#[test]
fn a_download_that_is_not_http_200_is_refused() {
    let Some(fx) = fixture() else { return };
    let key = signing_key(7);
    fx.serve_signed(&release(NEW, &fx.path("ran")), &key);
    let e = update(&fx.debian(&key, "204", 0), &v(NEW)).unwrap_err();
    assert!(
        matches!(&e, UpdateError::Download { status, .. } if status == "204"),
        "{e}"
    );
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::CommandFailed);
    assert_eq!(h.data_str("reason"), Some("download"));
    fx.assert_untouched();

    // curl's own failure (`--fail` on a 404 exits 22) keeps its structure.
    let e = update(&fx.debian(&key, "404", 22), &v(NEW)).unwrap_err();
    assert!(
        matches!(&e, UpdateError::Exec(ExecError::Failed { program: Program::Curl, status, .. })
            if *status == crate::exec::ChildStatus::Exited(22)),
        "{e}"
    );
    assert_eq!(HelperError::from(e).kind, ErrorKind::CommandFailed);
    fx.assert_untouched();
}

/// GitHub answers a release asset download with a redirect to its storage
/// host: the helper follows it once, itself, with the same fixed flags, and
/// sends the download token only to `releases_url`.
#[test]
fn a_github_redirect_to_the_asset_host_is_followed_once_without_the_token() {
    let Some(fx) = fixture() else { return };
    let key = signing_key(7);
    let new = release(NEW, &fx.path("ran"));
    fx.serve_signed(&new, &key);
    fx.redirect_to(ASSET_HOST);
    let token = "s3cr3t-T0ken";
    std::fs::write(fx.path("token"), format!("{token}\n")).unwrap();
    fx.chmod("token", 0o600);

    update(&fx.debian(&key, "200", 0), &v(NEW)).unwrap();
    assert_eq!(fx.read("bin/hlctrl-priv"), new);

    let calls = fx.curl_calls();
    assert_eq!(calls.len(), 4, "{calls:?}");
    let asset = "hlctrl-priv-x86_64-unknown-linux-musl";
    let url = format!("{RELEASES}/v{NEW}/{asset}");
    let want = [
        url.clone(),
        format!("{ASSET_HOST}/{asset}?sp=r&sig=a%2Bb%3D"),
        format!("{url}.sig"),
        format!("{ASSET_HOST}/{asset}.sig?sp=r&sig=a%2Bb%3D"),
    ];
    for (i, (call, want)) in calls.iter().zip(want).enumerate() {
        assert_eq!(call.last().unwrap(), &want);
        assert_eq!(call[call.len() - 2], "--", "{call:?}");
        let has = |pair: [&str; 2]| call.windows(2).any(|w| w == pair);
        assert!(has(["--proto", "=https"]), "{call:?}");
        assert!(has(["--max-redirs", "0"]), "{call:?}");
        assert!(call.iter().any(|a| a == "--globoff"), "{call:?}");
        assert!(!call.iter().any(|a| a == "--location"), "{call:?}");
        // The token goes to releases_url only, never to the asset host.
        let configured = call.iter().any(|a| a == "--config");
        assert_eq!(configured, i % 2 == 0, "{call:?}");
    }
    assert_eq!(
        String::from_utf8(fx.read("curl.config")).unwrap(),
        format!("header = \"Authorization: Bearer {token}\"\n").repeat(2)
    );
}

#[test]
fn a_redirect_anywhere_but_the_github_asset_hosts_is_refused() {
    let Some(fx) = fixture() else { return };
    let key = signing_key(7);
    let marker = fx.path("ran");
    fx.serve_signed(&release(NEW, &marker), &key);
    for location in [
        "https://evil.example.test/x",
        "http://release-assets.githubusercontent.com/x",
        "https://release-assets.githubusercontent.com.evil.test/x",
        "https://release-assets.githubusercontent.com@evil.test/x",
        "https://release-assets.githubusercontent.com:8443/x",
        "https://github.com/elsewhere",
        "https://release-assets.githubusercontent.com/x#frag",
        "https://release-assets.githubusercontent.com/x[1-2]",
    ] {
        fx.clear_calls();
        fx.redirect_to(location);
        let e = update(&fx.debian(&key, "200", 0), &v(NEW)).unwrap_err();
        assert!(matches!(e, UpdateError::Redirect { .. }), "{location}: {e}");
        let h = HelperError::from(e);
        assert_eq!(h.kind, ErrorKind::Denied, "{location}");
        assert_eq!(h.data_str("rule"), Some("update_redirect"), "{location}");
        // The redirect was not followed.
        assert_eq!(fx.curl_calls().len(), 1, "{location}");
        assert!(
            !std::path::Path::new(&marker).exists(),
            "{location}: it ran"
        );
        fx.assert_untouched();
    }
}

/// A redirect is followed once: the asset host must answer 200 itself.
#[test]
fn a_second_redirect_is_not_followed() {
    let Some(fx) = fixture() else { return };
    let key = signing_key(7);
    fx.serve_signed(&release(NEW, &fx.path("ran")), &key);
    fx.redirect_to(ASSET_HOST);
    let e = update(&fx.debian(&key, "302", 0), &v(NEW)).unwrap_err();
    assert!(
        matches!(&e, UpdateError::Download { status, .. } if status == "302"),
        "{e}"
    );
    assert_eq!(fx.curl_calls().len(), 2);
    fx.assert_untouched();
}

/// A `releases_url` on another host (a mirror) must answer 200: its
/// redirects are not followed.
#[test]
fn a_redirect_from_a_host_other_than_github_is_not_followed() {
    let Some(fx) = fixture() else { return };
    let key = signing_key(7);
    fx.serve_signed(&release(NEW, &fx.path("ran")), &key);
    fx.redirect_to(ASSET_HOST);
    let mut cfg = fx.debian(&key, "200", 0);
    cfg.update = Some(section_at(
        "https://mirror.example.test/o/r/releases/download",
        &key.verifying_key().to_bytes(),
    ));
    let e = update(&cfg, &v(NEW)).unwrap_err();
    assert!(
        matches!(&e, UpdateError::Download { status, .. } if status == "302"),
        "{e}"
    );
    assert_eq!(fx.curl_calls().len(), 1);
    fx.assert_untouched();
}

#[test]
fn the_same_version_is_unchanged_and_an_older_one_refused_without_a_download() {
    let Some(fx) = fixture() else { return };
    let key = signing_key(7);
    let cfg = fx.debian(&key, "200", 0);
    let r = update(&cfg, &v(OLD)).unwrap();
    assert_eq!(r.action, UpdateAction::Unchanged);
    assert_eq!((r.from.as_str(), r.to.as_str()), (OLD, OLD));
    let e = update(&cfg, &v("0.9.12")).unwrap_err();
    assert!(matches!(e, UpdateError::Downgrade { .. }), "{e}");
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::ValidationFailed);
    assert_eq!(h.data_str("reason"), Some("downgrade"));
    assert_eq!(h.data_str("installed"), Some(OLD));
    assert!(fx.curl_calls().is_empty());
    fx.assert_untouched();
}

#[test]
fn without_an_update_section_the_op_is_unavailable() {
    let Some(fx) = fixture() else { return };
    let mut cfg = fx.debian(&signing_key(7), "200", 0);
    cfg.update = None;
    let e = update(&cfg, &v(NEW)).unwrap_err();
    assert!(matches!(e, UpdateError::NotConfigured));
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::Unavailable);
    assert_eq!(h.data_str("feature"), Some("update"));
    assert_eq!(h.data_str("reason"), Some("not_configured"));
    assert!(fx.curl_calls().is_empty());
}

#[test]
fn another_architecture_is_refused() {
    let Some(fx) = fixture() else { return };
    let mut cfg = fx.debian(&signing_key(7), "200", 0);
    cfg.arch = "aarch64";
    let e = update(&cfg, &v(NEW)).unwrap_err();
    assert!(matches!(e, UpdateError::Arch { arch: "aarch64" }), "{e}");
    assert_eq!(HelperError::from(e).kind, ErrorKind::Unavailable);
    assert!(fx.curl_calls().is_empty());
}

#[test]
fn the_registry_token_reaches_curl_on_a_pipe_never_in_argv() {
    let Some(fx) = fixture() else { return };
    let key = signing_key(7);
    fx.serve_signed(&release(NEW, &fx.path("ran")), &key);
    let token = "s3cr3t-T0ken_value.~+/=";
    std::fs::write(fx.path("token"), format!("{token}\n")).unwrap();
    fx.chmod("token", 0o600);
    update(&fx.debian(&key, "200", 0), &v(NEW)).unwrap();
    let calls = fx.curl_calls();
    assert_eq!(calls.len(), 2);
    for call in &calls {
        assert!(call.iter().all(|a| !a.contains(token)), "{call:?}");
        let i = call.iter().position(|a| a == "--config").expect("--config");
        assert!(call[i + 1].starts_with("/proc/self/fd/"), "{call:?}");
    }
    let config = String::from_utf8(fx.read("curl.config")).unwrap();
    assert_eq!(
        config,
        format!("header = \"Authorization: Bearer {token}\"\n").repeat(2)
    );
}

#[test]
fn an_unsafe_or_malformed_registry_token_is_refused() {
    let Some(fx) = fixture() else { return };
    let key = signing_key(7);
    fx.serve_signed(&release(NEW, &fx.path("ran")), &key);
    std::fs::write(fx.path("token"), "tok\n").unwrap();
    fx.chmod("token", 0o640);
    let e = update(&fx.debian(&key, "200", 0), &v(NEW)).unwrap_err();
    assert!(matches!(e, UpdateError::Token { .. }), "{e}");
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::Denied);
    assert_eq!(h.data_str("rule"), Some("registry_token"));

    for bad in ["two words\n", "\n", "tok\"en\n", "a\r\r\n"] {
        std::fs::write(fx.path("token"), bad).unwrap();
        fx.chmod("token", 0o600);
        let e = update(&fx.debian(&key, "200", 0), &v(NEW)).unwrap_err();
        assert!(
            matches!(e, UpdateError::TokenInvalid { .. }),
            "{bad:?}: {e}"
        );
        assert_eq!(
            HelperError::from(e).data_str("reason"),
            Some("registry_token")
        );
    }
    assert!(fx.curl_calls().is_empty());
    fx.assert_untouched();
}

#[test]
fn a_second_update_is_locked() {
    let Some(fx) = fixture() else { return };
    let key = signing_key(7);
    let held = fixed::open_nofollow(&fx.path("bin"), OFlags::RDONLY | OFlags::DIRECTORY).unwrap();
    rustix::fs::flock(&held, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let mut cfg = fx.debian(&key, "200", 0);
    cfg.lock_wait = Duration::ZERO;
    let e = update(&cfg, &v(NEW)).unwrap_err();
    assert!(matches!(e, UpdateError::Busy { .. }), "{e}");
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::Locked);
    assert_eq!(h.data_str("reason"), Some("helper_update"));
    assert!(fx.curl_calls().is_empty());
    fx.assert_untouched();
}

#[test]
fn a_writable_binary_directory_is_refused() {
    let Some(fx) = fixture() else { return };
    fx.chmod("bin", 0o777);
    let e = update(&fx.debian(&signing_key(7), "200", 0), &v(NEW)).unwrap_err();
    assert!(
        matches!(
            e,
            UpdateError::Unsafe {
                problem: Problem::Writable { .. },
                ..
            }
        ),
        "{e}"
    );
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::Denied);
    assert_eq!(h.data_str("rule"), Some("update_dir"));
    fx.chmod("bin", 0o755);
    fx.assert_untouched();
}

#[test]
fn a_binary_replaced_since_start_is_a_conflict() {
    let Some(fx) = fixture() else { return };
    let mut cfg = fx.debian(&signing_key(7), "200", 0);
    let bin = fx.installed();
    cfg.binary = Ok(InstalledBinary {
        inode: (bin.inode.0, bin.inode.1 + 1),
        ..bin
    });
    let e = update(&cfg, &v(NEW)).unwrap_err();
    assert!(matches!(e, UpdateError::BinaryReplaced { .. }), "{e}");
    assert_eq!(
        HelperError::from(e).data_str("reason"),
        Some("binary_replaced")
    );
    assert!(fx.curl_calls().is_empty());
}

#[test]
fn without_curl_the_update_is_unavailable() {
    let Some(fx) = fixture() else { return };
    let cfg = fx.cfg(
        Programs::none(Platform::Debian),
        Some(section_for(&signing_key(7).verifying_key().to_bytes())),
    );
    let h = HelperError::from(update(&cfg, &v(NEW)).unwrap_err());
    assert_eq!(h.kind, ErrorKind::Unavailable);
    assert_eq!(h.data_str("feature"), Some("curl"));
}

#[test]
fn an_invalid_public_key_point_is_refused() {
    let Some(fx) = fixture() else { return };
    let mut cfg = fx.debian(&signing_key(7), "200", 0);
    // 32 bytes that decode, but are no Edwards point.
    let bad = (0u8..=255)
        .map(|b| [b; 32])
        .find(|k| ed25519_dalek::VerifyingKey::from_bytes(k).is_err())
        .expect("some constant byte string is not a point");
    cfg.update = Some(section_for(&bad));
    let e = update(&cfg, &v(NEW)).unwrap_err();
    assert!(matches!(e, UpdateError::PublicKey), "{e}");
}

// ---------------------------------------------------------------------------
// The signature
// ---------------------------------------------------------------------------

/// The committed fixture was made with the openssl CLI, as the release
/// pipeline signs:
///
/// ```text
/// openssl genpkey -algorithm ed25519 -out key.pem
/// openssl pkeyutl -sign -rawin -inkey key.pem -in blob.bin -out blob.bin.sig
/// openssl pkey -in key.pem -pubout -outform DER | tail -c 32 | base64 -w0
/// ```
///
/// (the private key was not kept).
#[test]
fn an_openssl_made_signature_verifies() {
    let blob = include_bytes!("testdata/blob.bin");
    let sig = include_bytes!("testdata/blob.bin.sig");
    let public = include_str!("testdata/public_key.b64");
    let update = section_for(
        &base64::engine::general_purpose::STANDARD
            .decode(public.trim_end())
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let key = ed25519_dalek::VerifyingKey::from_bytes(update.public_key()).unwrap();
    verify(&key, blob, sig).unwrap();
    let mut flipped = blob.to_vec();
    flipped[0] ^= 1;
    assert!(verify(&key, &flipped, sig).is_err());
    assert!(verify(&key, blob, &sig[..63]).is_err());
}

#[test]
fn verify_takes_exactly_a_raw_64_byte_signature() {
    let key = signing_key(1);
    let sig = key.sign(b"data").to_bytes();
    let vk = key.verifying_key();
    verify(&vk, b"data", &sig).unwrap();
    for bad in [&sig[..0], &sig[..63], &[&sig[..], &[0]].concat()[..]] {
        assert!(verify(&vk, b"data", bad).unwrap_err().contains("64 bytes"));
    }
    assert!(verify(&signing_key(2).verifying_key(), b"data", &sig).is_err());
}

// ---------------------------------------------------------------------------
// Pure parts
// ---------------------------------------------------------------------------

#[test]
fn the_release_url_is_the_tagged_release_asset() {
    assert_eq!(
        release_url(RELEASES, UpdateChannel::Release, &v("0.3.22")),
        format!("{RELEASES}/v0.3.22/hlctrl-priv-x86_64-unknown-linux-musl")
    );
}

#[test]
fn only_github_releases_redirect() {
    assert_eq!(redirect_hosts(RELEASES), GITHUB_ASSET_HOSTS);
    for other in [
        "https://github.com:443/o/r/releases/download",
        "https://github.com.evil.test/o/r/releases/download",
        "https://mirror.example.test/o/r/releases/download",
        "https://api.github.com/o/r",
    ] {
        assert!(redirect_hosts(other).is_empty(), "{other}");
    }
}

#[test]
fn redirect_targets() {
    let hosts = GITHUB_ASSET_HOSTS;
    for good in [
        "https://release-assets.githubusercontent.com/github-production-release-asset/212613049/ab27?sp=r&sv=2018-11-09&se=2026-12-19T17%3A15%3A13Z&rscd=attachment%3B+filename%3Dx&jwt=eyJ0.eyJp.yg_A-4",
        "https://objects.githubusercontent.com/github-production-release-asset-2e65be/1/2?X-Amz-Algorithm=AWS4-HMAC-SHA256",
    ] {
        assert_eq!(check_redirect(good, hosts), Ok(()), "{good}");
    }
    for bad in [
        "",
        "/relative",
        "http://release-assets.githubusercontent.com/x",
        "https://release-assets.githubusercontent.com",
        "https://release-assets.githubusercontent.com?x",
        "https://release-assets.githubusercontent.com.evil.test/x",
        "https://release-assets.githubusercontent.com@evil.test/x",
        "https://evil.test@release-assets.githubusercontent.com/x",
        "https://release-assets.githubusercontent.com:443/x",
        "https://RELEASE-ASSETS.githubusercontent.com/x",
        "https://release-assets.githubusercontent.com/x#y",
        "https://release-assets.githubusercontent.com/x{a,b}",
        "https://release-assets.githubusercontent.com/x y",
        "https://release-assets.githubusercontent.com/x\"",
        "https://release-assets.githubusercontent.com/x\n",
        "https://release-assets.githubusercontent.com/x\\y",
    ] {
        assert!(check_redirect(bad, hosts).is_err(), "{bad:?}");
    }
    let long = format!(
        "https://release-assets.githubusercontent.com/{}",
        "a".repeat(REDIRECT_URL_MAX)
    );
    assert!(check_redirect(&long, hosts).is_err());
    assert!(check_redirect("https://release-assets.githubusercontent.com/x", &[]).is_err());
}

#[test]
fn the_installed_binary_path_must_be_plain() {
    let b = InstalledBinary::at("/usr/local/libexec/hlctrl-priv", (1, 2)).unwrap();
    assert_eq!(
        (b.dir.as_str(), b.name.as_str()),
        ("/usr/local/libexec", "hlctrl-priv")
    );
    assert_eq!(
        b.join("hlctrl-priv.new"),
        "/usr/local/libexec/hlctrl-priv.new"
    );
    let root = InstalledBinary::at("/hlctrl-priv", (1, 2)).unwrap();
    assert_eq!(root.path(), "/hlctrl-priv");
    for bad in [
        "/usr/local/libexec/hlctrl-priv (deleted)",
        "relative/hlctrl-priv",
        "/usr/local/libexec/",
        "/usr/local/libexec/..",
    ] {
        assert!(InstalledBinary::at(bad, (1, 2)).is_err(), "{bad}");
    }
}

#[test]
fn registry_tokens() {
    assert_eq!(RegistryToken::parse(b"abc\n").unwrap().0, "abc");
    assert_eq!(RegistryToken::parse(b"abc\r\n").unwrap().0, "abc");
    assert_eq!(RegistryToken::parse(b"abc").unwrap().0, "abc");
    for bad in [&b""[..], b"\n", b"a b", b"abc\n\n", b"abc \n", b"\xff"] {
        assert!(RegistryToken::parse(bad).is_err(), "{bad:?}");
    }
    let t = RegistryToken::parse(b"secret").unwrap();
    assert!(!format!("{t:?}").contains("secret"));
}

#[test]
fn unit_states() {
    let s = |t| unit_state(t).unwrap();
    assert_eq!(
        s("ActiveState=activating\nSubState=start\nResult=success\n"),
        (
            UpdateState::Running,
            "ActiveState=activating SubState=start Result=success".into()
        )
    );
    assert_eq!(
        s("ActiveState=active\nSubState=running\nResult=success\n").0,
        UpdateState::Running
    );
    assert_eq!(
        s("ActiveState=failed\nSubState=failed\nResult=exit-code\n").0,
        UpdateState::Failed
    );
    assert_eq!(
        s("ActiveState=inactive\nSubState=dead\nResult=success\n").0,
        UpdateState::Idle
    );
    assert!(matches!(
        unit_state("ActiveState=inactive\n"),
        Err(UpdateError::UnitState { .. })
    ));
}

// ---------------------------------------------------------------------------
// NixOS
// ---------------------------------------------------------------------------

/// A fake systemctl: logs its argv to `systemctl.log`; `show -p LoadState`
/// prints `load_state`, any other `show` prints `show`.
fn systemctl(fx: &Fx, load_state: &str, show: &str) -> String {
    let path = fx.path("tools/systemctl");
    write_script(
        std::path::Path::new(&path),
        &format!(
            r#"#!/bin/sh
echo "$*" >> '{log}'
if [ "$1" = show ] && [ "$3" = LoadState ]; then printf '%s\n' '{load_state}'; exit 0; fi
if [ "$1" = show ]; then printf '{show}'; exit 0; fi
exit 0
"#,
            log = fx.path("systemctl.log"),
        ),
    );
    path
}

fn nixos(fx: &Fx, load_state: &str, show: &str) -> UpdateConfig {
    let sc = systemctl(fx, load_state, show);
    fx.cfg(
        Programs::for_tests(Platform::Nixos, &[(Program::Systemctl, sc.as_str())]),
        Some(section_for(&signing_key(7).verifying_key().to_bytes())),
    )
}

#[test]
fn on_nixos_the_upgrade_unit_is_started() {
    let fx = Fx::new();
    let cfg = nixos(&fx, "loaded", "");
    let r = update(&cfg, &v(NEW)).unwrap();
    assert_eq!(
        r,
        HelperUpdateResult {
            platform: Platform::Nixos,
            action: UpdateAction::Started,
            from: OLD.into(),
            to: NEW.into(),
        }
    );
    let log = String::from_utf8(fx.read("systemctl.log")).unwrap();
    assert_eq!(
        log,
        "show -p LoadState --value nixos-upgrade.service\n\
         reset-failed nixos-upgrade.service\n\
         start --no-block nixos-upgrade.service\n"
    );
    // The binary is not touched on NixOS.
    fx.assert_untouched();
}

#[test]
fn on_nixos_a_failed_reset_starts_nothing() {
    let fx = Fx::new();
    let path = fx.path("tools/systemctl");
    write_script(
        std::path::Path::new(&path),
        &format!(
            r#"#!/bin/sh
echo "$*" >> '{log}'
if [ "$1" = show ]; then printf 'loaded\n'; exit 0; fi
if [ "$1" = reset-failed ]; then echo boom >&2; exit 1; fi
exit 0
"#,
            log = fx.path("systemctl.log"),
        ),
    );
    let cfg = fx.cfg(
        Programs::for_tests(Platform::Nixos, &[(Program::Systemctl, path.as_str())]),
        Some(section_for(&signing_key(7).verifying_key().to_bytes())),
    );
    let e = update(&cfg, &v(NEW)).unwrap_err();
    assert_eq!(HelperError::from(e).kind, ErrorKind::CommandFailed);
    let log = String::from_utf8(fx.read("systemctl.log")).unwrap();
    assert!(
        log.contains("reset-failed") && !log.contains("start"),
        "{log}"
    );
}

#[test]
fn on_nixos_a_missing_unit_is_unavailable() {
    let fx = Fx::new();
    let e = update(&nixos(&fx, "not-found", ""), &v(NEW)).unwrap_err();
    assert!(
        matches!(&e, UpdateError::NixosUnitMissing { load_state } if load_state == "not-found"),
        "{e}"
    );
    let h = HelperError::from(e);
    assert_eq!(h.kind, ErrorKind::Unavailable);
    assert_eq!(h.data_str("feature"), Some("nixos_upgrade_unit"));
    let log = String::from_utf8(fx.read("systemctl.log")).unwrap();
    assert!(!log.contains("start"), "{log}");
}

#[test]
fn on_nixos_the_same_version_starts_nothing() {
    let fx = Fx::new();
    let r = update(&nixos(&fx, "loaded", ""), &v(OLD)).unwrap();
    assert_eq!(r.action, UpdateAction::Unchanged);
    assert!(!fx.exists("systemctl.log"));
}

#[test]
fn update_status_reads_the_unit_on_nixos_and_is_idle_on_debian() {
    let fx = Fx::new();
    let cfg = nixos(
        &fx,
        "loaded",
        "ActiveState=failed\\nSubState=failed\\nResult=exit-code\\n",
    );
    let s = status(&cfg).unwrap();
    assert_eq!(
        s,
        HelperUpdateStatusResult {
            platform: Platform::Nixos,
            state: UpdateState::Failed,
            installed_version: OLD.into(),
            detail: Some("ActiveState=failed SubState=failed Result=exit-code".into()),
        }
    );
    let log = String::from_utf8(fx.read("systemctl.log")).unwrap();
    assert_eq!(
        log,
        "show -p ActiveState -p SubState -p Result nixos-upgrade.service\n"
    );

    let debian = fx.cfg(Programs::none(Platform::Debian), None);
    assert_eq!(
        status(&debian).unwrap(),
        HelperUpdateStatusResult {
            platform: Platform::Debian,
            state: UpdateState::Idle,
            installed_version: OLD.into(),
            detail: None,
        }
    );
}
