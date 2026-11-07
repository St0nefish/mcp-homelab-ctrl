//! The bind check, table-driven against a fake filesystem.

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::compose::hostfs::Canonical;
use crate::compose::legacy::{bind_check as check, bind_check_with as check_with};
use crate::policy::Bind;
use crate::policy::classes::BindClass;
use crate::policy::load::parse_policy;
use crate::policy::schema::GrantKey;

/// A filesystem described by tables. Every path is absolute.
#[derive(Default)]
struct FakeFs {
    files: BTreeSet<&'static str>,
    dirs: BTreeSet<&'static str>,
    /// Symlinks only a non-root account could have made.
    untrusted: BTreeSet<&'static str>,
    /// Root-owned symlinks in root-owned directories, and their targets.
    trusted: BTreeMap<&'static str, &'static str>,
    /// Directories holding a `secrets` entry.
    with_secrets: BTreeSet<&'static str>,
    /// Directories too large for a `secrets/` scan.
    too_large: BTreeSet<&'static str>,
}

impl HostFs for FakeFs {
    fn canonicalize(&self, path: &NormPath) -> Result<Canonical, HostFsError> {
        let mut cur = String::new();
        let mut via = false;
        for c in path.components() {
            cur.push('/');
            cur.push_str(c);
            if self.untrusted.contains(cur.as_str()) {
                return Err(HostFsError::Symlink { at: cur });
            }
            if let Some(t) = self.trusted.get(cur.as_str()) {
                cur = (*t).to_string();
                via = true;
            }
        }
        if cur.is_empty() {
            cur.push('/');
        }
        let kind = if self.files.contains(cur.as_str()) {
            Some(Kind::File)
        } else if self.dirs.contains(cur.as_str()) || cur == "/" {
            Some(Kind::Dir)
        } else {
            None
        };
        Ok(Canonical {
            real: NormPath::parse(&cur).unwrap(),
            exists: kind.is_some(),
            kind,
            via_symlink: via,
        })
    }

    fn has_secrets_dir(&self, dir: &NormPath) -> Result<bool, HostFsError> {
        Ok(self.with_secrets.contains(dir.to_string().as_str()))
    }

    fn scan_secrets_dirs(&self, dir: &NormPath, roots: &[NormPath]) -> Result<Scan, HostFsError> {
        if self.too_large.contains(dir.to_string().as_str()) {
            return Ok(Scan::TooLarge);
        }
        let found = self.with_secrets.iter().find(|d| {
            let d = NormPath::parse(d).unwrap();
            is_at_or_beneath(&d, dir)
                && roots
                    .iter()
                    .any(|r| d.depth() > r.depth() && is_at_or_beneath(&d, r))
        });
        Ok(found.map_or(Scan::Clean, |d| Scan::Found(format!("{d}/secrets"))))
    }
}

fn fs() -> FakeFs {
    FakeFs {
        files: [
            "/pool1/docker/web/compose.yml",
            "/pool1/docker/web/secrets/db.env",
            "/pool1/docker/web/secrets/db",
            "/pool1/docker/web/app.env",
            "/pool1/docker/web/certs/server.key",
            "/pool1/docker/web/letsencrypt/acme.json",
            "/pool1/docker/db/compose.yml",
            "/pool1/docker/db/.env",
            "/pool1/docker/db/secrets/creds.env",
            "/pool1/docker/db/secrets/password",
            "/pool1/conf/x.env",
            "/srv/conf/x.env",
            "/run/docker.sock",
        ]
        .into(),
        dirs: [
            "/pool1",
            "/pool1/docker",
            "/pool1/docker/web",
            "/pool1/docker/web/secrets",
            "/pool1/docker/web/data",
            "/pool1/docker/web/letsencrypt",
            "/pool1/docker/web/certs",
            "/pool1/docker/db",
            "/pool1/docker/db/secrets",
            "/pool1/docker/db/data",
            "/pool1/docker/nosec",
            "/pool1/docker/nosec/data",
            "/pool1/media",
            "/pool3",
            "/pool3/apps",
            "/pool3/apps/blog",
            "/pool4",
            "/pool4/apps",
            "/pool4/apps/vault",
            "/pool4/apps/vault/secrets",
            "/etc",
            "/dev/dri",
            "/proc",
            "/run",
            "/var/lib/docker",
        ]
        .into(),
        untrusted: ["/pool1/docker/web/sub/.env", "/pool1/docker/web/link"].into(),
        trusted: [("/var/run", "/run")].into(),
        with_secrets: ["/pool1/docker/web", "/pool1/docker/db", "/pool4/apps/vault"].into(),
        too_large: ["/pool3"].into(),
    }
}

fn bind() -> Bind {
    let yaml = r#"
version: 1
peer_uid: 991
roots:
  docker:
    path: /pool1/docker
    projects: true
bind:
  allow: [/pool1, /pool3]
  global_profiles: [hw-transcode]
  profiles:
    hw-transcode:
      devices: ["/dev/dri/**"]
    host-metrics:
      sources: [/proc, /sys]
      read_only: true
    docker-socket:
      sources: [/var/run/docker.sock]
    backup:
      sources: [/pool1, /pool4, /pool3]
      read_only: true
      contains_secrets: true
  grants:
    web: [host-metrics]
    web/agent: [docker-socket]
    web/kopia: [backup]
"#;
    parse_policy(yaml).expect("fixture policy").bind().clone()
}

struct Case {
    name: &'static str,
    service: Option<&'static str>,
    kind: HostPathKind,
    path: &'static str,
    read_only: bool,
    raw: bool,
    optional: bool,
    expect: &'static str,
}

/// An `env_file` with `required: false`.
const fn optional(mut c: Case) -> Case {
    c.optional = true;
    c
}

const fn case(
    name: &'static str,
    service: Option<&'static str>,
    kind: HostPathKind,
    path: &'static str,
    read_only: bool,
    expect: &'static str,
) -> Case {
    Case {
        name,
        service,
        kind,
        path,
        read_only,
        raw: false,
        optional: false,
        expect,
    }
}

use HostPathKind as K;

const APP: Option<&str> = Some("app");
const KOPIA: Option<&str> = Some("kopia");

fn cases() -> Vec<Case> {
    vec![
        // The secrets rule.
        case(
            "own secrets via env_file",
            APP,
            K::EnvFile,
            "/pool1/docker/web/secrets/db.env",
            true,
            "ok:secrets_delivery",
        ),
        case(
            "own secrets via compose secrets",
            None,
            K::SecretFile,
            "/pool1/docker/web/secrets/db",
            true,
            "ok:secrets_delivery",
        ),
        case(
            "relative own secret",
            None,
            K::SecretFile,
            "./secrets/db",
            true,
            "ok:secrets_delivery",
        ),
        case(
            "other project's secrets via env_file",
            APP,
            K::EnvFile,
            "/pool1/docker/db/secrets/creds.env",
            true,
            "floor:foreign_secret",
        ),
        case(
            "other project's secrets via compose secrets",
            None,
            K::SecretFile,
            "/pool1/docker/db/secrets/password",
            true,
            "floor:foreign_secret",
        ),
        case(
            "other project's secrets via configs",
            None,
            K::ConfigFile,
            "/pool1/docker/db/secrets/password",
            true,
            "floor:foreign_secret",
        ),
        case(
            "other project's secrets by a relative path",
            None,
            K::SecretFile,
            "../db/secrets/password",
            true,
            "floor:foreign_secret",
        ),
        case(
            "a secrets/ deeper in the project's own tree",
            APP,
            K::EnvFile,
            "./data/secrets/x.env",
            true,
            "floor:foreign_secret",
        ),
        // What compose interpolates from is not delivery: its values reach
        // the rendered config.
        case(
            "own secrets via include env_file",
            None,
            K::IncludeEnvFile,
            "/pool1/docker/web/secrets/db.env",
            true,
            "secrets_interpolation",
        ),
        case(
            "other project's secrets via include env_file",
            None,
            K::IncludeEnvFile,
            "/pool1/docker/db/secrets/creds.env",
            true,
            "secrets_interpolation",
        ),
        case(
            "a dotenv inside secrets",
            None,
            K::Dotenv,
            "./secrets/.env",
            true,
            "secrets_interpolation",
        ),
        case(
            "a project-local include env_file",
            None,
            K::IncludeEnvFile,
            "./app.env",
            true,
            "ok:project_local",
        ),
        case(
            "other project's secrets via a bind",
            APP,
            K::VolumeBind,
            "/pool1/docker/db/secrets",
            false,
            "floor:secret_dir",
        ),
        case(
            "a file in other secrets via a bind",
            APP,
            K::VolumeBind,
            "/pool1/docker/db/secrets/creds.env",
            true,
            "floor:secret_dir",
        ),
        case(
            "own secrets dir via a bind",
            APP,
            K::VolumeBind,
            "./secrets",
            true,
            "floor:secret_dir",
        ),
        case(
            "SECRETS in any case",
            APP,
            K::VolumeBind,
            "./SeCrEtS/x",
            true,
            "floor:secret_dir",
        ),
        case(
            "own secrets via a device",
            APP,
            K::Device,
            "/pool1/docker/web/secrets/db",
            false,
            "floor:secret_dir",
        ),
        case(
            "secrets as a build context",
            APP,
            K::BuildContext,
            "./secrets",
            true,
            "floor:secret_dir",
        ),
        case(
            "a directory in secrets via env_file",
            APP,
            K::EnvFile,
            "./secrets",
            true,
            "not_regular_file",
        ),
        // Other projects.
        case(
            "other project's directory itself",
            APP,
            K::VolumeBind,
            "/pool1/docker/db",
            false,
            "floor:other_project",
        ),
        case(
            "other project's dir without secrets/ is still refused",
            APP,
            K::VolumeBind,
            "/pool1/docker/nosec",
            false,
            "floor:other_project",
        ),
        case(
            "other project's compose file",
            APP,
            K::VolumeBind,
            "/pool1/docker/db/compose.yml",
            true,
            "floor:other_project",
        ),
        case(
            "other project's .env via env_file",
            APP,
            K::EnvFile,
            "/pool1/docker/db/.env",
            true,
            "floor:other_project",
        ),
        case(
            "a data dir of a project with secrets/",
            APP,
            K::VolumeBind,
            "/pool1/docker/db/data",
            false,
            "ok:bind_allow",
        ),
        case(
            "a data dir of a project without secrets/",
            APP,
            K::VolumeBind,
            "/pool1/docker/nosec/data",
            false,
            "ok:bind_allow",
        ),
        case(
            "the docker root as a build context holds secrets/",
            APP,
            K::BuildContext,
            "/pool1/docker",
            true,
            "floor:secret_dir",
        ),
        case(
            "a projects root with no secrets/",
            APP,
            K::VolumeBind,
            "/pool3/apps",
            true,
            "ok:bind_allow",
        ),
        case(
            "above a projects root, too large to scan",
            APP,
            K::VolumeBind,
            "/pool3",
            true,
            "floor:scan_limit",
        ),
        // The project directory floor.
        case(
            "bind of ./",
            APP,
            K::VolumeBind,
            "./",
            false,
            "floor:project_dir",
        ),
        case(
            "bind of .",
            APP,
            K::VolumeBind,
            ".",
            false,
            "floor:project_dir",
        ),
        case(
            "bind of the rendered project dir (${PWD})",
            APP,
            K::VolumeBind,
            "/pool1/docker/web",
            false,
            "floor:project_dir",
        ),
        case(
            "bind of the project dir, trailing slash",
            APP,
            K::VolumeBind,
            "/pool1/docker/web/",
            true,
            "floor:project_dir",
        ),
        case(
            "bind of the parent",
            APP,
            K::VolumeBind,
            "../",
            false,
            "floor:project_dir",
        ),
        case(
            "bind of the docker root",
            APP,
            K::VolumeBind,
            "/pool1/docker",
            false,
            "floor:project_dir",
        ),
        case(
            "bind of /pool1",
            APP,
            K::VolumeBind,
            "/pool1",
            true,
            "floor:project_dir",
        ),
        case(
            "bind of /",
            APP,
            K::VolumeBind,
            "/",
            true,
            "floor:project_dir",
        ),
        case(
            "driver_opts bind of the project dir",
            APP,
            K::VolumeDriverOpts,
            "/pool1/docker/web",
            false,
            "floor:project_dir",
        ),
        case(
            "bind of the compose file",
            APP,
            K::VolumeBind,
            "./compose.yml",
            true,
            "floor:project_file",
        ),
        case(
            "bind of .env",
            APP,
            K::VolumeBind,
            "./.env",
            true,
            "floor:project_file",
        ),
        case(
            "bind of ./data",
            APP,
            K::VolumeBind,
            "./data",
            false,
            "ok:project_local",
        ),
        case(
            "bind of a new ./sub dir",
            APP,
            K::VolumeBind,
            "./new/sub",
            false,
            "ok:project_local",
        ),
        // Container refs, label files, optional env files.
        case(
            "volumes_from another container",
            APP,
            K::VolumesFrom,
            "container:other",
            false,
            "container_ref",
        ),
        case(
            "a label file in secrets/ is not a delivery",
            APP,
            K::LabelFile,
            "./secrets/db.env",
            true,
            "floor:secret_dir",
        ),
        case(
            "a label file in the project",
            APP,
            K::LabelFile,
            "./app.env",
            true,
            "ok:project_local",
        ),
        case(
            "a label file behind an untrusted symlink",
            APP,
            K::LabelFile,
            "./link/x",
            true,
            "symlink",
        ),
        case(
            "a required env_file missing from secrets/",
            APP,
            K::EnvFile,
            "./secrets/missing.env",
            true,
            "not_regular_file",
        ),
        optional(case(
            "an optional env_file missing from secrets/",
            APP,
            K::EnvFile,
            "./secrets/missing.env",
            true,
            "ok:secrets_delivery",
        )),
        optional(case(
            "an optional env_file that is a directory",
            APP,
            K::EnvFile,
            "./secrets",
            true,
            "not_regular_file",
        )),
        optional(case(
            "an optional env_file still obeys the path rules",
            APP,
            K::EnvFile,
            "/etc/missing.env",
            true,
            "not_allowed",
        )),
        // The whole-pool exception: `backup` (contains_secrets) granted to
        // `web/kopia`.
        case(
            "kopia binds /pool1:ro",
            KOPIA,
            K::VolumeBind,
            "/pool1",
            true,
            "ok:profile:backup",
        ),
        case(
            "kopia binds /pool4:ro, which holds secrets/",
            KOPIA,
            K::VolumeBind,
            "/pool4",
            true,
            "ok:profile:backup",
        ),
        case(
            "kopia binds /pool3:ro, too large to scan",
            KOPIA,
            K::VolumeBind,
            "/pool3",
            true,
            "ok:profile:backup",
        ),
        case(
            "kopia binds /pool1 rw",
            KOPIA,
            K::VolumeBind,
            "/pool1",
            false,
            "floor:project_dir",
        ),
        case(
            "kopia binds /pool4 rw",
            KOPIA,
            K::VolumeBind,
            "/pool4",
            false,
            "floor:secret_dir",
        ),
        case(
            "another service binds /pool4:ro",
            APP,
            K::VolumeBind,
            "/pool4",
            true,
            "floor:secret_dir",
        ),
        case(
            "another service binds /pool1:ro",
            APP,
            K::VolumeBind,
            "/pool1",
            true,
            "floor:project_dir",
        ),
        case(
            "kopia still may not bind its project dir",
            KOPIA,
            K::VolumeBind,
            "/pool1/docker/web",
            true,
            "floor:project_dir",
        ),
        case(
            "kopia still may not bind a secrets dir",
            KOPIA,
            K::VolumeBind,
            "/pool1/docker/db/secrets",
            true,
            "floor:secret_dir",
        ),
        case(
            "kopia's profile is no build context",
            KOPIA,
            K::BuildContext,
            "/pool4",
            true,
            "floor:secret_dir",
        ),
        case(
            "kopia's profile is no device",
            KOPIA,
            K::Device,
            "/pool1",
            true,
            "floor:project_dir",
        ),
        // Secret-looking file names are application data.
        case(
            "traefik's ./letsencrypt holding acme.json",
            Some("traefik"),
            K::VolumeBind,
            "./letsencrypt",
            false,
            "ok:project_local",
        ),
        case(
            "acme.json bound as a file",
            Some("traefik"),
            K::VolumeBind,
            "./letsencrypt/acme.json",
            false,
            "ok:project_local",
        ),
        case(
            "a .key file bound",
            APP,
            K::VolumeBind,
            "./certs/server.key",
            true,
            "ok:project_local",
        ),
        case(
            "a .key file via compose secrets",
            None,
            K::SecretFile,
            "./certs/server.key",
            true,
            "ok:project_local",
        ),
        case(
            "a .pem outside the project via secrets",
            None,
            K::SecretFile,
            "/pool1/ssl/x.pem",
            true,
            "ok:bind_allow",
        ),
        case(
            "an id_rsa via env_file",
            APP,
            K::EnvFile,
            "./id_rsa",
            true,
            "ok:project_local",
        ),
        // Paths outside the project.
        case(
            "the docker data root",
            APP,
            K::VolumeBind,
            "/var/lib/docker",
            true,
            "not_allowed",
        ),
        case("/etc", APP, K::VolumeBind, "/etc", true, "not_allowed"),
        case(
            "/etc/shadow env_file",
            APP,
            K::EnvFile,
            "/etc/shadow",
            true,
            "not_allowed",
        ),
        case(
            "bind.allow subtree",
            APP,
            K::VolumeBind,
            "/pool1/media",
            false,
            "ok:bind_allow",
        ),
        case(
            "absolute env_file elsewhere",
            APP,
            K::EnvFile,
            "/srv/conf/x.env",
            true,
            "not_allowed",
        ),
        case(
            "absolute env_file under bind.allow",
            APP,
            K::EnvFile,
            "/pool1/conf/x.env",
            true,
            "ok:bind_allow",
        ),
        case(
            "/dev/dri via a global profile",
            APP,
            K::Device,
            "/dev/dri",
            false,
            "ok:profile:hw-transcode",
        ),
        case(
            "a node under /dev/dri via the subtree",
            APP,
            K::Device,
            "/dev/dri/renderD128",
            false,
            "ok:profile:hw-transcode",
        ),
        case("/dev/sda", APP, K::Device, "/dev/sda", false, "not_allowed"),
        case(
            "a device is never under bind.allow",
            APP,
            K::Device,
            "/pool1/media/dev",
            false,
            "not_allowed",
        ),
        case(
            "docker.sock without a grant",
            APP,
            K::VolumeBind,
            "/var/run/docker.sock",
            false,
            "not_allowed",
        ),
        case(
            "docker.sock via a service grant",
            Some("agent"),
            K::VolumeBind,
            "/var/run/docker.sock",
            false,
            "ok:profile:docker-socket",
        ),
        case(
            "docker.sock by its real path via the grant",
            Some("agent"),
            K::VolumeBind,
            "/run/docker.sock",
            true,
            "ok:profile:docker-socket",
        ),
        case(
            "a read_only profile used rw",
            APP,
            K::VolumeBind,
            "/proc",
            false,
            "read_only_required:host-metrics",
        ),
        case(
            "a read_only profile used ro",
            APP,
            K::VolumeBind,
            "/proc",
            true,
            "ok:profile:host-metrics",
        ),
        case(
            "driver_opts bind outside",
            APP,
            K::VolumeDriverOpts,
            "/srv/data",
            false,
            "not_allowed",
        ),
        case(
            "driver_opts bind inside",
            APP,
            K::VolumeDriverOpts,
            "./data",
            false,
            "ok:project_local",
        ),
        case(
            "existing volume bound to /etc",
            APP,
            K::VolumeExisting,
            "/etc",
            false,
            "not_allowed",
        ),
        // Build.
        case(
            "build context outside the project",
            APP,
            K::BuildContext,
            "/opt/src",
            true,
            "not_allowed",
        ),
        case(
            "build context . with secrets/",
            APP,
            K::BuildContext,
            ".",
            true,
            "floor:secret_dir",
        ),
        case(
            "build context of /",
            APP,
            K::BuildContext,
            "/",
            true,
            "floor:secret_dir",
        ),
        case(
            "build ssh key outside",
            APP,
            K::BuildSsh,
            "/root/.ssh/id_ed25519",
            true,
            "not_allowed",
        ),
        // Symlinks and the pre-check.
        case(
            "a symlinked .env",
            None,
            K::Dotenv,
            "/pool1/docker/web/sub/.env",
            true,
            "symlink",
        ),
        case(
            "a symlink inside the project",
            APP,
            K::VolumeBind,
            "./link/x",
            false,
            "symlink",
        ),
        case(
            "a regular compose file",
            None,
            K::ComposeFile,
            "./compose.yml",
            true,
            "ok:project_local",
        ),
        case(
            "a compose file that is a directory",
            None,
            K::ComposeFile,
            "./data",
            true,
            "not_regular_file",
        ),
        // Compose-read files.
        case(
            "include outside the project",
            None,
            K::Include,
            "../../shared/compose.yml",
            true,
            "outside_project",
        ),
        case(
            "include of another project's compose file",
            None,
            K::Include,
            "../db/compose.yml",
            true,
            "floor:other_project",
        ),
        case(
            "include inside the project",
            None,
            K::Include,
            "./more.yml",
            true,
            "ok:project_local",
        ),
        case(
            "extends of /etc",
            APP,
            K::Extends,
            "/etc/x.yml",
            true,
            "outside_project",
        ),
        // Floor paths.
        case(
            "a snapshot directory",
            APP,
            K::VolumeBind,
            "./data/.zfs/snapshot",
            true,
            "floor:snapshot_dir",
        ),
        case(
            "docker/system",
            APP,
            K::VolumeBind,
            "/pool1/docker/system/x",
            true,
            "floor:docker_system",
        ),
    ]
}

fn scope_check(c: &Case, fs: &FakeFs, bind: &Bind) -> HostPathReport {
    let project = ProjectName::parse("web").unwrap();
    let dir = NormPath::parse("/pool1/docker/web").unwrap();
    let files = [
        NormPath::parse("/pool1/docker/web/compose.yml").unwrap(),
        NormPath::parse("/pool1/docker/web/.env").unwrap(),
    ];
    let roots = [
        NormPath::parse("/pool1/docker").unwrap(),
        NormPath::parse("/pool3/apps").unwrap(),
        NormPath::parse("/pool4/apps").unwrap(),
    ];
    let scope = Scope {
        project: &project,
        dir: &dir,
        project_files: &files,
        projects_roots: &roots,
        secrets_dirs: &[],
        compose_read: &[],
    };
    let hp = HostPath {
        service: c.service.map(str::to_string),
        kind: c.kind,
        path: c.path.to_string(),
        base: None,
        read_only: c.read_only,
        raw: c.raw,
        optional: c.optional,
    };
    check(&scope, bind, std::slice::from_ref(&hp), fs).remove(0)
}

#[test]
fn the_table() {
    let fs = fs();
    let bind = bind();
    let mut failures = Vec::new();
    for c in cases() {
        let r = scope_check(&c, &fs, &bind);
        let got = if r.allowed {
            format!("ok:{}", r.rule)
        } else {
            r.rule.clone()
        };
        if got != c.expect {
            failures.push(format!("{}: {} → {got}, want {}", c.name, c.path, c.expect));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

#[test]
fn a_build_context_of_the_project_dir_without_secrets_is_local() {
    let fs = fs();
    let project = ProjectName::parse("nosec").unwrap();
    let dir = NormPath::parse("/pool1/docker/nosec").unwrap();
    let roots = [NormPath::parse("/pool1/docker").unwrap()];
    let scope = Scope {
        project: &project,
        dir: &dir,
        project_files: &[],
        projects_roots: &roots,
        secrets_dirs: &[],
        compose_read: &[],
    };
    let hp = HostPath {
        service: Some("app".into()),
        kind: K::BuildContext,
        path: ".".into(),
        base: None,
        read_only: true,
        raw: false,
        optional: false,
    };
    // The project's own directory is judged by whether it holds a
    // `secrets/` now; `nosec` does not.
    let r = check(&scope, &bind(), &[hp], &fs).remove(0);
    assert!(r.allowed, "{r:?}");
    assert_eq!(r.rule, "project_local");
}

#[test]
fn raw_interpolation_is_refused_and_reported_as_written() {
    let fs = fs();
    let c = Case {
        name: "interpolated",
        service: APP,
        kind: K::EnvFile,
        path: "${CONF}/x.env",
        read_only: true,
        raw: true,
        optional: false,
        expect: "interpolated",
    };
    let r = scope_check(&c, &fs, &bind());
    assert!(!r.allowed);
    assert_eq!(r.rule, c.expect);
    assert_eq!(r.path, "${CONF}/x.env");
}

#[test]
fn a_dockerfile_resolves_against_its_context() {
    let fs = fs();
    let project = ProjectName::parse("web").unwrap();
    let dir = NormPath::parse("/pool1/docker/web").unwrap();
    let roots = [NormPath::parse("/pool1/docker").unwrap()];
    let scope = Scope {
        project: &project,
        dir: &dir,
        project_files: &[],
        projects_roots: &roots,
        secrets_dirs: &[],
        compose_read: &[],
    };
    let hp = HostPath {
        service: Some("app".into()),
        kind: K::Dockerfile,
        path: "../../../etc/Dockerfile".into(),
        base: Some("/pool1/docker/web/src".into()),
        read_only: true,
        raw: false,
        optional: false,
    };
    let r = check(&scope, &bind(), &[hp], &fs).remove(0);
    assert_eq!(r.path, "/pool1/etc/Dockerfile");
    assert_eq!(r.rule, "bind_allow");
}

#[test]
fn violations_and_the_denied_error_name_everything() {
    let fs = fs();
    let bind = bind();
    let reports: Vec<HostPathReport> = cases()
        .iter()
        .filter(|c| c.name == "/etc" || c.name == "bind of ./data")
        .map(|c| scope_check(c, &fs, &bind))
        .collect();
    let v = violations(&reports);
    assert_eq!(v.len(), 1);
    let e = denied(v);
    assert_eq!(e.kind, crate::proto::error::ErrorKind::BindDenied);
    assert!(
        e.message
            .contains("service app: volume_bind /etc (not_allowed)"),
        "{}",
        e.message
    );
    assert_eq!(e.data["violations"][0]["rule"], "not_allowed");
    assert_eq!(e.data["violations"][0]["kind"], "volume_bind");
}

#[test]
fn lexical_normalization() {
    let base = NormPath::parse("/p/web").unwrap();
    let l = |s| lexical(s, &base).map(|p| p.to_string());
    assert_eq!(l("./a/../b").as_deref(), Some("/p/web/b"));
    assert_eq!(l("../../..").as_deref(), Some("/"));
    assert_eq!(l("~/.ssh").as_deref(), Some("/root/.ssh"));
    assert_eq!(l("~bob/x"), None);
    assert_eq!(l(""), None);
    assert_eq!(l("/abs//x/").as_deref(), Some("/abs/x"));
}

// ---------------------------------------------------------------------------
// Classes and vetted socket proxies
// ---------------------------------------------------------------------------

/// A node with every class enabled, one write-tier proxy opted in by
/// service, and a socket profile granted to two services.
fn class_bind() -> Bind {
    let yaml = r#"
version: 1
peer_uid: 991
roots:
  docker:
    path: /pool1/docker
    projects: true
bind:
  classes: [gpu, host-metrics, host-logs]
  write_proxies: [web/rw-proxy]
  profiles:
    docker-socket:
      sources: [/var/run/docker.sock]
  grants:
    web/agent: [docker-socket]
    web/granted-proxy: [docker-socket]
"#;
    parse_policy(yaml).expect("fixture policy").bind().clone()
}

/// `docker_state`: read-only image and container state, for the one
/// service it is granted to; everything else under `docker/system` stays
/// behind the floor, and every other rule still applies.
#[test]
fn docker_state_sets_only_the_docker_system_floor_aside() {
    let yaml = r#"
version: 1
peer_uid: 991
roots:
  docker:
    path: /pool1/docker
    projects: true
bind:
  global_profiles: [anything]
  profiles:
    anything:
      sources: ["/pool1/docker/system/**"]
    docker-state:
      sources: ["/pool1/docker/system/image/**", "/pool1/docker/system/containers/**"]
      read_only: true
      docker_state: true
  grants:
    web/cadvisor: [docker-state]
"#;
    let b = parse_policy(yaml).expect("policy").bind().clone();
    let mut fs = fs();
    fs.untrusted.insert("/pool1/docker/system/image/link");
    fs.trusted.insert(
        "/pool1/docker/system/image/moved",
        "/pool1/docker/system/volumes",
    );
    let verdict = |service: &str, kind: HostPathKind, path: &str, ro: bool| {
        let hp = HostPath::new(Some(service), kind, path, ro);
        web_scope_check(&b, &[hp], &BTreeMap::new(), &fs).remove(0)
    };
    let image = "/pool1/docker/system/image/zfs/layerdb";
    let containers = "/pool1/docker/system/containers/abc";
    for (service, kind, path, ro, want) in [
        (
            "cadvisor",
            K::VolumeBind,
            image,
            true,
            "ok:profile:docker-state",
        ),
        (
            "cadvisor",
            K::VolumeBind,
            containers,
            true,
            "ok:profile:docker-state",
        ),
        (
            "cadvisor",
            K::VolumeDriverOpts,
            containers,
            true,
            "ok:profile:docker-state",
        ),
        // Read-write, a device, or another service: the floor.
        (
            "cadvisor",
            K::VolumeBind,
            image,
            false,
            "floor:docker_system",
        ),
        ("cadvisor", K::Device, image, false, "floor:docker_system"),
        ("app", K::VolumeBind, image, true, "floor:docker_system"),
        // Not image or container state: the floor, even for a global profile.
        (
            "cadvisor",
            K::VolumeBind,
            "/pool1/docker/system/volumes/x",
            true,
            "floor:docker_system",
        ),
        (
            "cadvisor",
            K::VolumeBind,
            "/pool1/docker/system/overlay2",
            true,
            "floor:docker_system",
        ),
        (
            "cadvisor",
            K::VolumeBind,
            "/pool1/docker/system",
            true,
            "floor:docker_system",
        ),
        // Symlinks and other floors still win.
        (
            "cadvisor",
            K::VolumeBind,
            "/pool1/docker/system/image/link/x",
            true,
            "symlink",
        ),
        (
            "cadvisor",
            K::VolumeBind,
            "/pool1/docker/system/image/moved/x",
            true,
            "floor:docker_system",
        ),
        (
            "cadvisor",
            K::VolumeBind,
            "/pool1/docker/system/image/.zfs/snapshot/s",
            true,
            "floor:snapshot_dir",
        ),
    ] {
        assert_eq!(
            verdict(service, kind, path, ro),
            want,
            "{service} {kind} {path} ro={ro}"
        );
    }
}

/// The packaged example policy names every class and validates.
#[test]
fn the_example_policy_enables_every_class() {
    let p = parse_policy(include_str!("../../../../../packaging/policy.example.yaml"))
        .expect("packaging/policy.example.yaml");
    assert_eq!(p.bind().classes, BindClass::ALL);
    assert_eq!(p.bind().write_proxies.len(), 1);
}

fn web_scope_check(
    bind: &Bind,
    paths: &[HostPath],
    facts: &BTreeMap<String, ServiceFacts>,
    fs: &FakeFs,
) -> Vec<String> {
    let project = ProjectName::parse("web").unwrap();
    let dir = NormPath::parse("/pool1/docker/web").unwrap();
    let files = [NormPath::parse("/pool1/docker/web/compose.yml").unwrap()];
    let roots = [NormPath::parse("/pool1/docker").unwrap()];
    let scope = Scope {
        project: &project,
        dir: &dir,
        project_files: &files,
        projects_roots: &roots,
        secrets_dirs: &[],
        compose_read: &[],
    };
    check_with(&scope, bind, paths, facts, fs)
        .into_iter()
        .map(|r| {
            if r.allowed {
                format!("ok:{}", r.rule)
            } else {
                r.rule
            }
        })
        .collect()
}

fn one(bind: &Bind, kind: HostPathKind, path: &str, read_only: bool, fs: &FakeFs) -> String {
    let hp = HostPath::new(Some("app"), kind, path, read_only);
    web_scope_check(bind, &[hp], &BTreeMap::new(), fs).remove(0)
}

#[test]
fn classes_admit_their_paths_and_nothing_else() {
    let fs = fs();
    let b = class_bind();
    for (kind, path, ro, want) in [
        // gpu: devices only, read-write.
        (K::Device, "/dev/dri", false, "ok:class:gpu"),
        (K::Device, "/dev/dri/renderD128", false, "ok:class:gpu"),
        (K::Device, "/dev/kfd", false, "ok:class:gpu"),
        (K::Device, "/dev/nvidia0", false, "ok:class:gpu"),
        (K::Device, "/dev/nvidiactl", false, "ok:class:gpu"),
        (
            K::Device,
            "/dev/nvidia-caps/nvidia-cap1",
            false,
            "ok:class:gpu",
        ),
        (K::VolumeBind, "/dev/dri", false, "not_allowed"),
        // Raw disks are in no class.
        (K::Device, "/dev/sda", false, "not_allowed"),
        (K::Device, "/dev/nvme0n1", false, "not_allowed"),
        (K::Device, "/dev/disk/by-id/ata-x", false, "not_allowed"),
        (K::Device, "/dev/nvidia", false, "not_allowed"),
        // host-metrics: exact paths, read-only, not as devices.
        (K::VolumeBind, "/proc", true, "ok:class:host-metrics"),
        (K::VolumeBind, "/sys", true, "ok:class:host-metrics"),
        (
            K::VolumeBind,
            "/sys/fs/cgroup",
            true,
            "ok:class:host-metrics",
        ),
        (K::VolumeBind, "/run/udev", true, "ok:class:host-metrics"),
        (
            K::VolumeBind,
            "/etc/os-release",
            true,
            "ok:class:host-metrics",
        ),
        (
            K::VolumeBind,
            "/var/lib/node_exporter/textfile",
            true,
            "ok:class:host-metrics",
        ),
        (
            K::VolumeBind,
            "/proc",
            false,
            "read_only_required:host-metrics",
        ),
        (K::VolumeBind, "/proc/1", true, "not_allowed"),
        (K::VolumeBind, "/etc", true, "not_allowed"),
        (K::VolumeBind, "/etc/shadow", true, "not_allowed"),
        (
            K::VolumeBind,
            "/etc/machine-id",
            true,
            "ok:class:host-metrics",
        ),
        (
            K::VolumeBind,
            "/etc/machine-id",
            false,
            "read_only_required:host-metrics",
        ),
        (K::Device, "/proc", false, "not_allowed"),
        (K::EnvFile, "/etc/os-release", true, "not_allowed"),
        // host-logs.
        (
            K::VolumeBind,
            "/var/log/journal",
            true,
            "ok:class:host-logs",
        ),
        (
            K::VolumeBind,
            "/var/log/journal",
            false,
            "read_only_required:host-logs",
        ),
        (K::VolumeBind, "/var/log", true, "not_allowed"),
        // The docker socket is no class's.
        (K::VolumeBind, "/var/run/docker.sock", true, "not_allowed"),
    ] {
        assert_eq!(one(&b, kind, path, ro, &fs), want, "{kind} {path} ro={ro}");
    }
    // Not enabled, not admitted.
    assert_eq!(
        one(&Bind::default(), K::VolumeBind, "/proc", true, &fs),
        "not_allowed"
    );
}

/// A `devices:` entry that is not an absolute path is a CDI device name,
/// not a host path: extraction makes it a device request, and a device path
/// that is not absolute never resolves beneath the project directory.
#[test]
fn a_cdi_device_name_is_no_project_local_path() {
    let fs = fs();
    for b in [Bind::default(), class_bind()] {
        for name in [
            "nvidia.com/gpu=0",
            "nvidia.com/gpu=all",
            "cdi:vendor.com/class=0",
            "cdi",
            "dev/dri",
            "./dev/dri",
        ] {
            assert_eq!(
                one(&b, K::Device, name, false, &fs),
                "invalid_path",
                "{name}"
            );
        }
    }
    let cfg = serde_json::json!({"services": {"app": {"image": "x", "devices": [
        "nvidia.com/gpu=0",
        "cdi:vendor.com/class=0:/dev/x",
        {"source": "vendor.com/class=1", "target": "vendor.com/class=1", "permissions": "rwm"},
        "/dev/dri:/dev/dri"
    ]}}});
    let r = crate::compose::extract::rendered(cfg.to_string().as_bytes(), "web").unwrap();
    let devices: Vec<&str> = r
        .host_paths
        .iter()
        .filter(|h| h.kind == K::Device)
        .map(|h| h.path.as_str())
        .collect();
    assert_eq!(devices, ["/dev/dri"]);
    let verdicts = web_scope_check(&Bind::default(), &r.host_paths, &r.facts, &fs);
    assert!(
        !verdicts.iter().any(|v| v == "ok:project_local"),
        "{verdicts:?}"
    );
}

/// A class is an allowance at rule 7: symlink and floor refusals win.
#[test]
fn floors_and_symlinks_win_over_classes() {
    let mut fs = fs();
    fs.untrusted.insert("/run/udev");
    fs.trusted
        .insert("/var/lib/node_exporter", "/pool1/docker/system");
    fs.trusted
        .insert("/var/log/journal", "/pool1/docker/db/secrets");
    fs.trusted
        .insert("/dev/dri", "/pool1/docker/web/.zfs/snapshot");
    let b = class_bind();
    assert_eq!(one(&b, K::VolumeBind, "/run/udev", true, &fs), "symlink");
    assert_eq!(
        one(
            &b,
            K::VolumeBind,
            "/var/lib/node_exporter/textfile",
            true,
            &fs
        ),
        "floor:docker_system"
    );
    assert_eq!(
        one(&b, K::VolumeBind, "/var/log/journal", true, &fs),
        "floor:secret_dir"
    );
    assert_eq!(
        one(&b, K::Device, "/dev/dri/renderD128", false, &fs),
        "floor:snapshot_dir"
    );
}

fn tecnativa(env: &[(&str, &str)]) -> ServiceFacts {
    ServiceFacts {
        image: Some("tecnativa/docker-socket-proxy:0.3".into()),
        image_pinned: Some("tecnativa/docker-socket-proxy:0.3".into()),
        environment: env
            .iter()
            .map(|(k, v)| ((*k).to_string(), Some((*v).to_string())))
            .collect(),
        ..ServiceFacts::default()
    }
}

/// `service` mounting the socket (and `extra` paths), with `facts`: the
/// socket's verdict.
fn proxy_verdict(
    b: &Bind,
    service: &str,
    facts: ServiceFacts,
    socket: &str,
    extra: &[(HostPathKind, &str)],
) -> String {
    let fs = fs();
    let mut paths = vec![HostPath::new(Some(service), K::VolumeBind, socket, true)];
    for (kind, p) in extra {
        paths.push(HostPath::new(Some(service), *kind, p, true));
    }
    let facts = BTreeMap::from([(service.to_string(), facts)]);
    web_scope_check(b, &paths, &facts, &fs).remove(0)
}

#[test]
fn a_vetted_proxy_mounts_the_socket_by_tier() {
    let b = class_bind();
    let sock = "/var/run/docker.sock";
    // Read tier: no policy line.
    assert_eq!(
        proxy_verdict(&b, "proxy", tecnativa(&[("CONTAINERS", "1")]), sock, &[]),
        "ok:socket_proxy:read"
    );
    assert_eq!(
        proxy_verdict(&b, "proxy", tecnativa(&[]), "/run/docker.sock", &[]),
        "ok:socket_proxy:read",
        "the socket's real path"
    );
    // An env_file is not a mount.
    assert_eq!(
        proxy_verdict(
            &b,
            "proxy",
            tecnativa(&[("POST", "0")]),
            sock,
            &[(K::EnvFile, "/pool1/docker/web/app.env")]
        ),
        "ok:socket_proxy:read"
    );
    // Write tier: needs the opt-in.
    let post = || tecnativa(&[("POST", "1")]);
    assert_eq!(
        proxy_verdict(&b, "proxy", post(), sock, &[]),
        "socket_proxy_write_not_allowed"
    );
    assert_eq!(
        proxy_verdict(&b, "rw-proxy", post(), sock, &[]),
        "ok:socket_proxy:write"
    );
    let mut by_project = class_bind();
    by_project.write_proxies = vec![GrantKey::parse("web").unwrap()];
    assert_eq!(
        proxy_verdict(&by_project, "proxy", post(), sock, &[]),
        "ok:socket_proxy:write"
    );
    // A profile grant still admits a write-tier proxy it names.
    assert_eq!(
        proxy_verdict(&b, "granted-proxy", post(), sock, &[]),
        "ok:profile:docker-socket"
    );
    // Wollomatic, from its flags.
    let wollo = |args: &[&str]| ServiceFacts {
        image: Some("ghcr.io/wollomatic/socket-proxy:1".into()),
        image_pinned: Some("ghcr.io/wollomatic/socket-proxy:1".into()),
        command: Some(args.iter().map(|s| s.to_string()).collect()),
        ..ServiceFacts::default()
    };
    assert_eq!(
        proxy_verdict(&b, "proxy", wollo(&["-allowGET=.*"]), sock, &[]),
        "ok:socket_proxy:read"
    );
    assert_eq!(
        proxy_verdict(&b, "proxy", wollo(&["-allowPOST=.*"]), sock, &[]),
        "socket_proxy_write_not_allowed"
    );
}

#[test]
fn each_disqualifier_leaves_the_socket_to_the_profiles() {
    let b = class_bind();
    let sock = "/var/run/docker.sock";
    let base = || tecnativa(&[]);
    type Extra = Vec<(HostPathKind, &'static str)>;
    type Disqualify = fn(&mut ServiceFacts);
    let mut cases: Vec<(&str, ServiceFacts, Extra)> = vec![
        ("extra bind", base(), vec![(K::VolumeBind, "/pool1/media")]),
        (
            "project-local bind",
            base(),
            vec![(K::VolumeBind, "/pool1/docker/web/data")],
        ),
        ("a device", base(), vec![(K::Device, "/dev/dri")]),
        (
            "a build context",
            base(),
            vec![(K::BuildContext, "/pool1/docker/web/src")],
        ),
        (
            "a secret file",
            base(),
            vec![(K::SecretFile, "/pool1/docker/web/secrets/db")],
        ),
    ];
    let disqualifiers: [(&str, Disqualify); 13] = [
        ("privileged", |f| f.privileged = true),
        ("cap_add", |f| f.cap_add = vec!["NET_ADMIN".into()]),
        ("group_add", |f| f.group_add = vec!["video".into()]),
        ("device request", |f| {
            f.device_requests = vec![crate::compose::extract::DeviceRequest::Runtime(
                "nvidia".into(),
            )]
        }),
        ("devices", |f| f.devices = true),
        ("host namespace", |f| f.host_namespace = true),
        ("unconfined", |f| f.unconfined = true),
        ("volumes_from", |f| f.volumes_from = true),
        ("built here", |f| f.build = true),
        ("its repository built in the project", |f| {
            f.image_built = true
        }),
        ("not pinned by the helper", |f| {
            f.image_pinned = None;
        }),
        ("wrong image", |f| f.image = Some("alpine:3.21".into())),
        ("lookalike registry", |f| {
            f.image = Some("evil.example/tecnativa/docker-socket-proxy".into());
        }),
    ];
    for (name, set) in disqualifiers {
        let mut f = base();
        set(&mut f);
        cases.push((name, f, Vec::new()));
    }
    for (name, facts, extra) in cases {
        // Not a proxy: judged like any service, and nothing grants it.
        assert_eq!(
            proxy_verdict(&b, "proxy", facts.clone(), sock, &extra),
            "not_allowed",
            "{name}"
        );
        // A service granted the socket profile keeps it.
        assert_eq!(
            proxy_verdict(&b, "agent", facts, sock, &extra),
            "ok:profile:docker-socket",
            "{name}"
        );
    }
    let fs = fs();
    // A proxy image whose only mount is not the socket is no proxy.
    let paths = [HostPath::new(Some("proxy"), K::VolumeBind, "/etc", true)];
    let facts = BTreeMap::from([("proxy".to_string(), base())]);
    assert_eq!(web_scope_check(&b, &paths, &facts, &fs), ["not_allowed"]);
    // Without facts (the pre-check), no service is a proxy.
    assert_eq!(one(&b, K::VolumeBind, sock, true, &fs), "not_allowed");
}

/// A project lies at any depth below a projects root: its own `secrets/` is
/// delivered, a neighbouring top-level project's directory is refused, and a
/// `secrets/` at any depth is a secrets directory.
#[test]
fn a_nested_project_is_judged_by_its_top_level_directory() {
    let mut fs = fs();
    fs.files.insert("/pool1/docker/games/valheim/compose.yml");
    fs.files.insert("/pool1/docker/games/valheim/secrets/pw");
    fs.files
        .insert("/pool1/docker/games/valheim/secrets/pw.env");
    fs.dirs.insert("/pool1/docker/games");
    fs.dirs.insert("/pool1/docker/games/valheim");
    fs.dirs.insert("/pool1/docker/games/valheim/config");
    fs.dirs.insert("/pool1/docker/games/valheim/secrets");
    let project = ProjectName::parse("valheim").unwrap();
    let dir = NormPath::parse("/pool1/docker/games/valheim").unwrap();
    let roots = [NormPath::parse("/pool1/docker").unwrap()];
    let scope = Scope {
        project: &project,
        dir: &dir,
        project_files: &[],
        projects_roots: &roots,
        secrets_dirs: &[],
        compose_read: &[],
    };
    let run = |kind, path: &str, ro: bool| {
        let hp = HostPath {
            service: Some("app".into()),
            kind,
            path: path.to_string(),
            base: None,
            read_only: ro,
            raw: false,
            optional: false,
        };
        let r = check(&scope, &bind(), &[hp], &fs).remove(0);
        if r.allowed {
            format!("ok:{}", r.rule)
        } else {
            r.rule
        }
    };
    assert_eq!(
        run(
            K::EnvFile,
            "/pool1/docker/games/valheim/secrets/pw.env",
            true
        ),
        "ok:secrets_delivery"
    );
    assert_eq!(
        run(K::SecretFile, "./secrets/pw", true),
        "ok:secrets_delivery"
    );
    // A secrets directory is no bind source.
    assert_eq!(
        run(K::VolumeBind, "/pool1/docker/games/valheim/secrets", true),
        "floor:secret_dir"
    );
    // Another top-level directory is another project.
    assert_eq!(
        run(K::VolumeBind, "/pool1/docker/web", true),
        "floor:other_project"
    );
    // Its own tree is its own.
    assert_eq!(
        run(K::VolumeBind, "/pool1/docker/games/valheim/config", false),
        "ok:project_local"
    );
}

/// A project that is also a group: its own directory can lie above another
/// project's `secrets/`, and mounting that directory would carry them along.
#[test]
fn a_parent_project_cannot_mount_a_directory_holding_a_nested_projects_secrets() {
    let mut fs = fs();
    for d in [
        "/pool1/docker/ctl",
        "/pool1/docker/ctl/boxes",
        "/pool1/docker/ctl/boxes/one",
        "/pool1/docker/ctl/boxes/one/secrets",
        "/pool1/docker/ctl/plain",
    ] {
        fs.dirs.insert(d);
    }
    fs.files.insert("/pool1/docker/ctl/compose.yml");
    let project = ProjectName::parse("ctl").unwrap();
    let dir = NormPath::parse("/pool1/docker/ctl").unwrap();
    let roots = [NormPath::parse("/pool1/docker").unwrap()];
    let secrets = [NormPath::parse("/pool1/docker/ctl/boxes/one/secrets").unwrap()];
    let scope = Scope {
        project: &project,
        dir: &dir,
        project_files: &[],
        projects_roots: &roots,
        secrets_dirs: &secrets,
        compose_read: &[],
    };
    let run = |kind, path: &str| {
        let hp = HostPath {
            service: Some("app".into()),
            kind,
            path: path.to_string(),
            base: None,
            read_only: false,
            raw: false,
            optional: false,
        };
        let r = check(&scope, &bind(), &[hp], &fs).remove(0);
        if r.allowed {
            format!("ok:{}", r.rule)
        } else {
            r.rule
        }
    };
    // The directory that contains the nested secrets, and the one above it.
    assert_eq!(run(K::VolumeBind, "./boxes"), "floor:secret_dir");
    assert_eq!(run(K::VolumeBind, "./boxes/one"), "floor:secret_dir");
    // A build context is a mount of the tree too.
    assert_eq!(run(K::BuildContext, "./boxes"), "floor:secret_dir");
    // A sibling that holds none is still its own.
    assert_eq!(run(K::VolumeBind, "./plain"), "ok:project_local");
}

/// A policy granting `web/writer` a read-write `contains_secrets` profile
/// over `/pool1` and `/pool4`, and `web/reader` a read-only one over the
/// same sources.
fn writer_bind() -> Bind {
    let yaml = r#"
version: 1
peer_uid: 991
roots:
  docker:
    path: /pool1/docker
    projects: true
bind:
  profiles:
    pools-rw:
      sources: ["/pool1/**", "/pool4/**"]
      contains_secrets: true
    pools-ro:
      sources: ["/pool1/**", "/pool4/**"]
      read_only: true
      contains_secrets: true
  grants:
    web/writer: [pools-rw]
    web/reader: [pools-ro]
"#;
    parse_policy(yaml).expect("fixture policy").bind().clone()
}

/// A read-write `contains_secrets` profile admits a read-write mount above
/// `secrets/` directories and the project directory for the one service it
/// is granted to; every floor that is not the whole-pool exception's still
/// refuses.
#[test]
fn a_read_write_contains_secrets_profile_admits_read_write_mounts() {
    let fs = fs();
    let b = writer_bind();
    let verdict = |service: &str, kind: HostPathKind, path: &str, ro: bool| {
        let hp = HostPath::new(Some(service), kind, path, ro);
        let project = ProjectName::parse("web").unwrap();
        let dir = NormPath::parse("/pool1/docker/web").unwrap();
        let files = [
            NormPath::parse("/pool1/docker/web/compose.yml").unwrap(),
            NormPath::parse("/pool1/docker/web/.env").unwrap(),
        ];
        let roots = [
            NormPath::parse("/pool1/docker").unwrap(),
            NormPath::parse("/pool4/apps").unwrap(),
        ];
        let secrets = [
            NormPath::parse("/pool1/docker/db/secrets").unwrap(),
            NormPath::parse("/pool1/docker/nosec/secrets").unwrap(),
            NormPath::parse("/pool4/apps/vault/secrets").unwrap(),
        ];
        let scope = Scope {
            project: &project,
            dir: &dir,
            project_files: &files,
            projects_roots: &roots,
            secrets_dirs: &secrets,
            compose_read: &[],
        };
        let r = check(&scope, &b, &[hp], &fs).remove(0);
        if r.allowed {
            format!("ok:{}", r.rule)
        } else {
            r.rule
        }
    };
    for (service, kind, path, ro, want) in [
        // The exception, read-write and read-only.
        (
            "writer",
            K::VolumeBind,
            "/pool1",
            false,
            "ok:profile:pools-rw",
        ),
        (
            "writer",
            K::VolumeBind,
            "/pool1",
            true,
            "ok:profile:pools-rw",
        ),
        (
            "writer",
            K::VolumeBind,
            "/pool4",
            false,
            "ok:profile:pools-rw",
        ),
        (
            "writer",
            K::VolumeDriverOpts,
            "/pool1/docker",
            false,
            "ok:profile:pools-rw",
        ),
        // Beneath another project's directory: its data, read-write.
        (
            "writer",
            K::VolumeBind,
            "/pool1/docker/db/data",
            false,
            "ok:profile:pools-rw",
        ),
        // A read_only profile: a read-write mount gets no exception.
        (
            "reader",
            K::VolumeBind,
            "/pool1",
            true,
            "ok:profile:pools-ro",
        ),
        (
            "reader",
            K::VolumeBind,
            "/pool1",
            false,
            "floor:project_dir",
        ),
        ("reader", K::VolumeBind, "/pool4", false, "floor:secret_dir"),
        (
            "reader",
            K::VolumeBind,
            "/pool4/media",
            false,
            "read_only_required:pools-ro",
        ),
        // Secrets directories, at any depth.
        (
            "writer",
            K::VolumeBind,
            "/pool1/docker/db/secrets",
            false,
            "floor:secret_dir",
        ),
        (
            "writer",
            K::VolumeBind,
            "/pool1/docker/web/secrets",
            false,
            "floor:secret_dir",
        ),
        (
            "writer",
            K::VolumeBind,
            "/pool4/apps/vault/secrets/x",
            false,
            "floor:secret_dir",
        ),
        // Another project's directory and files themselves.
        (
            "writer",
            K::VolumeBind,
            "/pool1/docker/db",
            false,
            "floor:other_project",
        ),
        (
            "writer",
            K::VolumeBind,
            "/pool1/docker/db/compose.yml",
            false,
            "floor:other_project",
        ),
        (
            "writer",
            K::VolumeBind,
            "/pool1/docker/db/.env",
            false,
            "floor:other_project",
        ),
        // The project's own directory and files.
        (
            "writer",
            K::VolumeBind,
            "/pool1/docker/web",
            false,
            "floor:project_dir",
        ),
        (
            "writer",
            K::VolumeBind,
            "/pool1/docker/web/compose.yml",
            false,
            "floor:project_file",
        ),
        (
            "writer",
            K::VolumeBind,
            "/pool1/docker/web/.env",
            false,
            "floor:project_file",
        ),
        // Symlinks, devices, build contexts, other floors.
        (
            "writer",
            K::VolumeBind,
            "/pool1/docker/web/link/x",
            false,
            "symlink",
        ),
        ("writer", K::Device, "/pool1", false, "floor:project_dir"),
        ("writer", K::Device, "/pool4", false, "floor:secret_dir"),
        (
            "writer",
            K::BuildContext,
            "/pool4",
            false,
            "floor:secret_dir",
        ),
        (
            "writer",
            K::BuildContext,
            "/pool1/docker",
            false,
            "floor:secret_dir",
        ),
        (
            "writer",
            K::VolumeBind,
            "/pool1/docker/system/x",
            false,
            "floor:docker_system",
        ),
        (
            "writer",
            K::VolumeBind,
            "/pool1/x/.zfs/snapshot",
            false,
            "floor:snapshot_dir",
        ),
        // Another service of the project.
        ("app", K::VolumeBind, "/pool1", false, "floor:project_dir"),
        ("app", K::VolumeBind, "/pool4", false, "floor:secret_dir"),
        ("app", K::VolumeBind, "/pool4", true, "floor:secret_dir"),
    ] {
        assert_eq!(
            verdict(service, kind, path, ro),
            want,
            "{service} {kind} {path} ro={ro}"
        );
    }
}

/// The box-manager shape: a project that is also a group, its nested
/// projects' `secrets/` directories nominal (none exists). By default a
/// directory above them is refused; a read-write `contains_secrets` profile
/// granted to one `project/service` admits it for that service only, and
/// never through a bare-project grant.
#[test]
fn a_read_write_contains_secrets_profile_admits_a_group_of_nested_projects() {
    let mut fs = fs();
    for d in [
        "/pool1/docker/ctl",
        "/pool1/docker/ctl/boxes",
        "/pool1/docker/ctl/boxes/one",
        "/pool1/docker/ctl/boxes/two",
        "/pool1/docker/ctl/plain",
    ] {
        fs.dirs.insert(d);
    }
    fs.files.insert("/pool1/docker/ctl/compose.yml");
    fs.untrusted.insert("/pool1/docker/ctl/boxes/two/link");
    let project = ProjectName::parse("ctl").unwrap();
    let dir = NormPath::parse("/pool1/docker/ctl").unwrap();
    let files = [NormPath::parse("/pool1/docker/ctl/compose.yml").unwrap()];
    let roots = [NormPath::parse("/pool1/docker").unwrap()];
    // Nominal: neither exists on the filesystem.
    let secrets = [
        NormPath::parse("/pool1/docker/ctl/boxes/one/secrets").unwrap(),
        NormPath::parse("/pool1/docker/ctl/boxes/two/secrets").unwrap(),
    ];
    let scope = Scope {
        project: &project,
        dir: &dir,
        project_files: &files,
        projects_roots: &roots,
        secrets_dirs: &secrets,
        compose_read: &[],
    };
    let policy = |profile: &str, grant: &str| {
        let yaml = format!(
            r#"
version: 1
peer_uid: 991
roots:
  docker:
    path: /pool1/docker
    projects: true
bind:
  profiles:
    boxes:
      sources: ["/pool1/docker/ctl/boxes/**"]
      contains_secrets: true
{profile}
  grants:
    {grant}: [boxes]
"#
        );
        parse_policy(&yaml).expect("fixture policy").bind().clone()
    };
    let rw = policy("", "ctl/manager");
    let ro = policy("      read_only: true", "ctl/manager");
    let run = |b: &Bind, service: &str, kind, path: &str, ro: bool| {
        let hp = HostPath {
            service: Some(service.into()),
            kind,
            path: path.to_string(),
            base: None,
            read_only: ro,
            raw: false,
            optional: false,
        };
        let r = check(&scope, b, &[hp], &fs).remove(0);
        if r.allowed {
            format!("ok:{}", r.rule)
        } else {
            r.rule
        }
    };

    // The default, no profile: the nominal secrets refuse the group.
    let none = Bind::default();
    assert_eq!(
        run(&none, "manager", K::VolumeBind, "./boxes", false),
        "floor:secret_dir"
    );
    assert_eq!(
        run(&none, "manager", K::VolumeBind, "./boxes", true),
        "floor:secret_dir"
    );
    assert_eq!(
        run(&none, "manager", K::VolumeBind, "./boxes/one", false),
        "floor:secret_dir"
    );
    assert_eq!(
        run(&none, "manager", K::VolumeBind, "./plain", false),
        "ok:project_local"
    );

    // Read-write profile, the granted service: admitted, either way.
    assert_eq!(
        run(&rw, "manager", K::VolumeBind, "./boxes", false),
        "ok:profile:boxes"
    );
    assert_eq!(
        run(&rw, "manager", K::VolumeBind, "./boxes", true),
        "ok:profile:boxes"
    );
    assert_eq!(
        run(&rw, "manager", K::VolumeDriverOpts, "./boxes/one", false),
        "ok:profile:boxes"
    );
    // ...but not a secrets directory, a symlink, a device or a build context.
    assert_eq!(
        run(&rw, "manager", K::VolumeBind, "./boxes/one/secrets", false),
        "floor:secret_dir"
    );
    assert_eq!(
        run(&rw, "manager", K::VolumeBind, "./boxes/two/link/x", false),
        "symlink"
    );
    assert_eq!(
        run(&rw, "manager", K::Device, "/pool1/docker/ctl/boxes", false),
        "floor:secret_dir"
    );
    assert_eq!(
        run(&rw, "manager", K::BuildContext, "./boxes", false),
        "floor:secret_dir"
    );
    // Its own directory and files stay refused: the profile does not cover
    // them, and the floor would refuse them anyway.
    assert_eq!(
        run(&rw, "manager", K::VolumeBind, ".", false),
        "floor:project_dir"
    );
    assert_eq!(
        run(&rw, "manager", K::VolumeBind, "./compose.yml", false),
        "floor:project_file"
    );
    // Another service of the project: the default.
    assert_eq!(
        run(&rw, "app", K::VolumeBind, "./boxes", false),
        "floor:secret_dir"
    );

    // Read-only profile: a read-only mount is admitted, a read-write one
    // gets no exception.
    assert_eq!(
        run(&ro, "manager", K::VolumeBind, "./boxes", true),
        "ok:profile:boxes"
    );
    assert_eq!(
        run(&ro, "manager", K::VolumeBind, "./boxes", false),
        "floor:secret_dir"
    );

    // The same profile granted to another project's service, or (past the
    // policy load, which refuses it) to the bare project: the default.
    let elsewhere = policy("", "web/manager");
    assert_eq!(
        run(&elsewhere, "manager", K::VolumeBind, "./boxes", false),
        "floor:secret_dir"
    );
    let mut bare = rw.clone();
    let names = bare.grants.pop_first().expect("one grant").1;
    bare.grants.insert(GrantKey::parse("ctl").unwrap(), names);
    assert_eq!(
        run(&bare, "manager", K::VolumeBind, "./boxes", false),
        "floor:secret_dir"
    );
    assert_eq!(
        run(&bare, "manager", K::VolumeBind, "./boxes", true),
        "floor:secret_dir"
    );
}

/// A writable mount may not contain another mount's source: docker mounts
/// that source by path again at every start, so a container writing above
/// it could replace it first. Equal sources, read-only outer mounts and
/// siblings are not refused.
#[test]
fn a_writable_mount_may_not_contain_another_mounts_source() {
    let fs = fs();
    let b = bind();
    let run = |paths: &[(Option<&str>, HostPathKind, &str, bool)]| {
        let hps: Vec<HostPath> = paths
            .iter()
            .map(|(s, k, p, ro)| HostPath::new(*s, *k, p, *ro))
            .collect();
        web_scope_check(&b, &hps, &BTreeMap::new(), &fs)
    };
    // Across services, and within one.
    assert_eq!(
        run(&[
            (APP, K::VolumeBind, "./data", false),
            (Some("db"), K::VolumeBind, "./data/sub", true),
        ]),
        ["writable_contains_mount", "ok:project_local"]
    );
    assert_eq!(
        run(&[
            (APP, K::VolumeBind, "./data", false),
            (APP, K::VolumeBind, "./data/sub", false),
        ]),
        ["writable_contains_mount", "ok:project_local"]
    );
    // A secret or config file is a bind mount too; so is a bound volume.
    assert_eq!(
        run(&[
            (APP, K::VolumeBind, "./data", false),
            (None, K::ConfigFile, "./data/app.conf", true),
        ]),
        ["writable_contains_mount", "ok:project_local"]
    );
    assert_eq!(
        run(&[
            (APP, K::VolumeDriverOpts, "./data", false),
            (APP, K::VolumeExisting, "./data/x", true),
        ]),
        ["writable_contains_mount", "ok:project_local"]
    );
    // Beneath a bind.allow tree as well.
    assert_eq!(
        run(&[
            (APP, K::VolumeBind, "/pool1/media", false),
            (Some("db"), K::VolumeBind, "/pool1/media/films", true),
        ]),
        ["writable_contains_mount", "ok:bind_allow"]
    );
    // Not refused: the same source twice, a read-only outer mount, siblings.
    assert_eq!(
        run(&[
            (APP, K::VolumeBind, "./data", false),
            (Some("db"), K::VolumeBind, "./data", false),
        ]),
        ["ok:project_local", "ok:project_local"]
    );
    assert_eq!(
        run(&[
            (APP, K::VolumeBind, "./data", true),
            (Some("db"), K::VolumeBind, "./data/sub", false),
        ]),
        ["ok:project_local", "ok:project_local"]
    );
    assert_eq!(
        run(&[
            (APP, K::VolumeBind, "./data", false),
            (Some("db"), K::VolumeBind, "./certs", false),
        ]),
        ["ok:project_local", "ok:project_local"]
    );
}

/// A writable mount may cover no file compose reads: compose reads it for
/// the render the check judges and again for the verb. A read-only mount
/// may, and one beside the file is not refused.
#[test]
fn a_writable_mount_may_not_cover_a_file_compose_reads() {
    let fs = fs();
    let b = bind();
    let project = ProjectName::parse("web").unwrap();
    let dir = NormPath::parse("/pool1/docker/web").unwrap();
    let files = [NormPath::parse("/pool1/docker/web/compose.yml").unwrap()];
    let roots = [NormPath::parse("/pool1/docker").unwrap()];
    let read = [NormPath::parse("/pool1/docker/web/inc/base.yml").unwrap()];
    let scope = Scope {
        project: &project,
        dir: &dir,
        project_files: &files,
        projects_roots: &roots,
        secrets_dirs: &[],
        compose_read: &read,
    };
    let run = |paths: &[(Option<&str>, HostPathKind, &str, bool)]| {
        let hps: Vec<HostPath> = paths
            .iter()
            .map(|(s, k, p, ro)| HostPath::new(*s, *k, p, *ro))
            .collect();
        check_with(&scope, &b, &hps, &BTreeMap::new(), &fs)
            .into_iter()
            .map(|r| {
                if r.allowed {
                    format!("ok:{}", r.rule)
                } else {
                    r.rule
                }
            })
            .collect::<Vec<_>>()
    };
    // An included file the pre-check read.
    assert_eq!(
        run(&[(APP, K::VolumeBind, "./inc", false)]),
        ["writable_contains_compose_file"]
    );
    assert_eq!(
        run(&[(APP, K::VolumeBind, "./inc/base.yml", false)]),
        ["writable_contains_compose_file"]
    );
    assert_eq!(
        run(&[(APP, K::VolumeBind, "./inc", true)]),
        ["ok:project_local"]
    );
    assert_eq!(
        run(&[(APP, K::VolumeBind, "./inc/other", false)]),
        ["ok:project_local"]
    );
    // An env_file or label_file of the rendered config, in any service.
    assert_eq!(
        run(&[
            (APP, K::VolumeBind, "./data", false),
            (Some("db"), K::EnvFile, "./data/app.env", true),
        ]),
        ["writable_contains_compose_file", "ok:project_local"]
    );
    assert_eq!(
        run(&[
            (APP, K::VolumeBind, "./data", false),
            (APP, K::LabelFile, "./data/x.labels", true),
        ]),
        ["writable_contains_compose_file", "ok:project_local"]
    );
    assert_eq!(
        run(&[
            (APP, K::VolumeBind, "./data", true),
            (APP, K::EnvFile, "./data/app.env", true),
        ]),
        ["ok:project_local", "ok:project_local"]
    );
}

/// The pre-check's compose-read files are the real paths of its compose
/// files, `.env`, includes, extends, env files and label files.
#[test]
fn compose_read_lists_every_file_compose_reads() {
    let fs = fs();
    let project = ProjectName::parse("web").unwrap();
    let dir = NormPath::parse("/pool1/docker/web").unwrap();
    let roots = [NormPath::parse("/pool1/docker").unwrap()];
    let scope = Scope {
        project: &project,
        dir: &dir,
        project_files: &[],
        projects_roots: &roots,
        secrets_dirs: &[],
        compose_read: &[],
    };
    let paths = [
        HostPath::new(None, K::Include, "./inc/a.yml", true),
        HostPath::new(APP, K::Extends, "./ext/b.yml", true),
        HostPath::new(APP, K::EnvFile, "./app.env", true),
        HostPath::new(APP, K::VolumeBind, "./data", false),
    ];
    let got: Vec<String> = compose_read(&scope, &paths, &fs)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        got,
        [
            "/pool1/docker/web/inc/a.yml",
            "/pool1/docker/web/ext/b.yml",
            "/pool1/docker/web/app.env",
        ]
    );
}

/// An `include` or `extends` naming a remote resource is refused, reported
/// as written: compose would fetch it, and nothing it names is pre-checked.
#[test]
fn a_remote_include_or_extends_is_refused() {
    let fs = fs();
    let b = bind();
    let project = ProjectName::parse("web").unwrap();
    let dir = NormPath::parse("/pool1/docker/web").unwrap();
    let scope = Scope {
        project: &project,
        dir: &dir,
        project_files: &[],
        projects_roots: &[],
        secrets_dirs: &[],
        compose_read: &[],
    };
    for (kind, path) in [
        (K::Include, "oci://registry.example/stack:1"),
        (K::Include, "https://github.com/example/stack.git"),
        (K::Include, "git@github.com:example/stack.git"),
        (K::Extends, "https://github.com/example/stack.git"),
        // Any user, scp-like; any scheme; a bare host:path.
        (K::Include, "deploy@git.example.org:infra/base.git"),
        (K::Extends, "deploy@git.example.org:base.yml"),
        (K::Include, "git.example.org:infra/base.yml"),
        (K::Include, "ssh://git.example.org/infra/base.git"),
        (K::Include, "github.com/example/stack"),
        (K::Include, "user@host/compose.yml"),
    ] {
        let mut hp = HostPath::new(None, kind, path, true);
        hp.raw = true;
        let r = check(&scope, &b, &[hp], &fs).remove(0);
        assert!(!r.allowed, "{path}");
        assert_eq!(r.rule, "remote_include", "{path}");
        assert_eq!(r.path, path);
    }
    // A local include is judged as before, an `@` or `:` past its first
    // component included.
    assert_eq!(
        one(&b, K::Include, "./inc/a.yml", true, &fs),
        "ok:project_local"
    );
    assert_eq!(
        one(&b, K::Include, "inc/a@b:c.yml", true, &fs),
        "ok:project_local"
    );
}

/// The judge records every finding a path crosses: an `env_file` reached
/// through a symlink into another project's `.env` is `OutOfScope`
/// (`floor:other_project`) and then `Strict` (`symlink`), so admitting the
/// first cannot hide the second. The node policy reports the first, as it
/// always has.
#[test]
fn a_strict_finding_is_not_hidden_behind_an_out_of_scope_one() {
    let mut fs = fs();
    fs.trusted
        .insert("/pool1/docker/web/db.env", "/pool1/docker/db/.env");
    let project = ProjectName::parse("web").unwrap();
    let dir = NormPath::parse("/pool1/docker/web").unwrap();
    let files = [NormPath::parse("/pool1/docker/web/compose.yml").unwrap()];
    let roots = [NormPath::parse("/pool1/docker").unwrap()];
    let scope = Scope {
        project: &project,
        dir: &dir,
        project_files: &files,
        projects_roots: &roots,
        secrets_dirs: &[],
        compose_read: &[],
    };
    let hp = HostPath::new(Some("app"), HostPathKind::EnvFile, "./db.env", true);
    let judged = super::check(&scope, std::slice::from_ref(&hp), &fs).remove(0);
    let rules: Vec<String> = judged
        .trail()
        .iter()
        .map(|c| c.rule().map_or_else(|| "in_scope".into(), BindRule::id))
        .collect();
    assert_eq!(rules, ["floor:other_project", "symlink"]);
    assert!(matches!(judged.class(), Class::OutOfScope { .. }));
    assert!(matches!(judged.trail()[1], Class::Strict(_)));
    let r = check(&scope, &bind(), &[hp], &fs).remove(0);
    assert_eq!((r.allowed, r.rule.as_str()), (false, "floor:other_project"));
}
