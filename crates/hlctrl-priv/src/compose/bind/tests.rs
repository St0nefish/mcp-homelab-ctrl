//! The bind check, table-driven against a fake filesystem.

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::compose::hostfs::Canonical;
use crate::policy::load::parse_policy;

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
                    .any(|r| d.depth() == r.depth() + 1 && is_at_or_beneath(&d, r))
        });
        Ok(found.map_or(Scan::Clean, |d| Scan::Found(format!("{d}/secrets"))))
    }
}

fn fs() -> FakeFs {
    FakeFs {
        files: [
            "/fast/docker/web/compose.yml",
            "/fast/docker/web/secrets/db.env",
            "/fast/docker/web/secrets/db",
            "/fast/docker/web/app.env",
            "/fast/docker/web/certs/server.key",
            "/fast/docker/web/letsencrypt/acme.json",
            "/fast/docker/db/compose.yml",
            "/fast/docker/db/.env",
            "/fast/docker/db/secrets/creds.env",
            "/fast/docker/db/secrets/password",
            "/fast/conf/x.env",
            "/srv/conf/x.env",
            "/run/docker.sock",
        ]
        .into(),
        dirs: [
            "/fast",
            "/fast/docker",
            "/fast/docker/web",
            "/fast/docker/web/secrets",
            "/fast/docker/web/data",
            "/fast/docker/web/letsencrypt",
            "/fast/docker/web/certs",
            "/fast/docker/db",
            "/fast/docker/db/secrets",
            "/fast/docker/db/data",
            "/fast/docker/nosec",
            "/fast/docker/nosec/data",
            "/fast/media",
            "/scratch",
            "/scratch/apps",
            "/scratch/apps/blog",
            "/bulk",
            "/bulk/apps",
            "/bulk/apps/vault",
            "/bulk/apps/vault/secrets",
            "/etc",
            "/dev/dri",
            "/proc",
            "/run",
            "/var/lib/docker",
        ]
        .into(),
        untrusted: ["/fast/docker/web/sub/.env", "/fast/docker/web/link"].into(),
        trusted: [("/var/run", "/run")].into(),
        with_secrets: ["/fast/docker/web", "/fast/docker/db", "/bulk/apps/vault"].into(),
        too_large: ["/scratch"].into(),
    }
}

fn bind() -> Bind {
    let toml = r#"
version = 1
peer_uid = 991

[roots.docker]
path = "/fast/docker"
projects = true

[bind]
allow = ["/fast", "/scratch"]
global_profiles = ["hw-transcode"]

[bind.profiles.hw-transcode]
devices = ["/dev/dri/**"]

[bind.profiles.host-metrics]
sources = ["/proc", "/sys"]
read_only = true

[bind.profiles.docker-socket]
sources = ["/var/run/docker.sock"]

[bind.profiles.backup]
sources = ["/fast", "/bulk", "/scratch"]
read_only = true
contains_secrets = true

[bind.grants]
web = ["host-metrics"]
"web/agent" = ["docker-socket"]
"web/kopia" = ["backup"]
"#;
    parse_policy(toml).expect("fixture policy").bind().clone()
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
            "/fast/docker/web/secrets/db.env",
            true,
            "ok:secrets_delivery",
        ),
        case(
            "own secrets via compose secrets",
            None,
            K::SecretFile,
            "/fast/docker/web/secrets/db",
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
            "/fast/docker/db/secrets/creds.env",
            true,
            "ok:secrets_delivery",
        ),
        case(
            "other project's secrets via compose secrets",
            None,
            K::SecretFile,
            "/fast/docker/db/secrets/password",
            true,
            "ok:secrets_delivery",
        ),
        case(
            "other project's secrets via configs",
            None,
            K::ConfigFile,
            "/fast/docker/db/secrets/password",
            true,
            "ok:secrets_delivery",
        ),
        // What compose interpolates from is not delivery: its values reach
        // the rendered config.
        case(
            "own secrets via include env_file",
            None,
            K::IncludeEnvFile,
            "/fast/docker/web/secrets/db.env",
            true,
            "secrets_interpolation",
        ),
        case(
            "other project's secrets via include env_file",
            None,
            K::IncludeEnvFile,
            "/fast/docker/db/secrets/creds.env",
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
            "/fast/docker/db/secrets",
            false,
            "floor:secret_dir",
        ),
        case(
            "a file in other secrets via a bind",
            APP,
            K::VolumeBind,
            "/fast/docker/db/secrets/creds.env",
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
            "./secrets/db",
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
            "/fast/docker/db/secrets",
            true,
            "not_regular_file",
        ),
        // Other projects.
        case(
            "other project's directory itself",
            APP,
            K::VolumeBind,
            "/fast/docker/db",
            false,
            "floor:other_project",
        ),
        case(
            "other project's dir without secrets/ is still refused",
            APP,
            K::VolumeBind,
            "/fast/docker/nosec",
            false,
            "floor:other_project",
        ),
        case(
            "other project's compose file",
            APP,
            K::VolumeBind,
            "/fast/docker/db/compose.yml",
            true,
            "floor:other_project",
        ),
        case(
            "other project's .env via env_file",
            APP,
            K::EnvFile,
            "/fast/docker/db/.env",
            true,
            "floor:other_project",
        ),
        case(
            "a data dir of a project with secrets/",
            APP,
            K::VolumeBind,
            "/fast/docker/db/data",
            false,
            "ok:bind_allow",
        ),
        case(
            "a data dir of a project without secrets/",
            APP,
            K::VolumeBind,
            "/fast/docker/nosec/data",
            false,
            "ok:bind_allow",
        ),
        case(
            "the docker root as a build context holds secrets/",
            APP,
            K::BuildContext,
            "/fast/docker",
            true,
            "floor:secret_dir",
        ),
        case(
            "a projects root with no secrets/",
            APP,
            K::VolumeBind,
            "/scratch/apps",
            true,
            "ok:bind_allow",
        ),
        case(
            "above a projects root, too large to scan",
            APP,
            K::VolumeBind,
            "/scratch",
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
            "/fast/docker/web",
            false,
            "floor:project_dir",
        ),
        case(
            "bind of the project dir, trailing slash",
            APP,
            K::VolumeBind,
            "/fast/docker/web/",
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
            "/fast/docker",
            false,
            "floor:project_dir",
        ),
        case(
            "bind of /fast",
            APP,
            K::VolumeBind,
            "/fast",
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
            "/fast/docker/web",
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
            "/fast/docker/db/secrets",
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
            "kopia binds /fast:ro",
            KOPIA,
            K::VolumeBind,
            "/fast",
            true,
            "ok:profile:backup",
        ),
        case(
            "kopia binds /bulk:ro, which holds secrets/",
            KOPIA,
            K::VolumeBind,
            "/bulk",
            true,
            "ok:profile:backup",
        ),
        case(
            "kopia binds /scratch:ro, too large to scan",
            KOPIA,
            K::VolumeBind,
            "/scratch",
            true,
            "ok:profile:backup",
        ),
        case(
            "kopia binds /fast rw",
            KOPIA,
            K::VolumeBind,
            "/fast",
            false,
            "floor:project_dir",
        ),
        case(
            "kopia binds /bulk rw",
            KOPIA,
            K::VolumeBind,
            "/bulk",
            false,
            "floor:secret_dir",
        ),
        case(
            "another service binds /bulk:ro",
            APP,
            K::VolumeBind,
            "/bulk",
            true,
            "floor:secret_dir",
        ),
        case(
            "another service binds /fast:ro",
            APP,
            K::VolumeBind,
            "/fast",
            true,
            "floor:project_dir",
        ),
        case(
            "kopia still may not bind its project dir",
            KOPIA,
            K::VolumeBind,
            "/fast/docker/web",
            true,
            "floor:project_dir",
        ),
        case(
            "kopia still may not bind a secrets dir",
            KOPIA,
            K::VolumeBind,
            "/fast/docker/db/secrets",
            true,
            "floor:secret_dir",
        ),
        case(
            "kopia's profile is no build context",
            KOPIA,
            K::BuildContext,
            "/bulk",
            true,
            "floor:secret_dir",
        ),
        case(
            "kopia's profile is no device",
            KOPIA,
            K::Device,
            "/fast",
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
            "/fast/ssl/x.pem",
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
            "/fast/media",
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
            "/fast/conf/x.env",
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
            "/fast/media/dev",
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
            "/fast/docker/web/sub/.env",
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
            "/fast/docker/system/x",
            true,
            "floor:docker_system",
        ),
    ]
}

fn scope_check(c: &Case, fs: &FakeFs, bind: &Bind) -> HostPathReport {
    let project = ProjectName::parse("web").unwrap();
    let dir = NormPath::parse("/fast/docker/web").unwrap();
    let files = [
        NormPath::parse("/fast/docker/web/compose.yml").unwrap(),
        NormPath::parse("/fast/docker/web/.env").unwrap(),
    ];
    let roots = [
        NormPath::parse("/fast/docker").unwrap(),
        NormPath::parse("/scratch/apps").unwrap(),
        NormPath::parse("/bulk/apps").unwrap(),
    ];
    let scope = Scope {
        project: &project,
        dir: &dir,
        project_files: &files,
        projects_roots: &roots,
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
    let dir = NormPath::parse("/fast/docker/nosec").unwrap();
    let roots = [NormPath::parse("/fast/docker").unwrap()];
    let scope = Scope {
        project: &project,
        dir: &dir,
        project_files: &[],
        projects_roots: &roots,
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
    let dir = NormPath::parse("/fast/docker/web").unwrap();
    let roots = [NormPath::parse("/fast/docker").unwrap()];
    let scope = Scope {
        project: &project,
        dir: &dir,
        project_files: &[],
        projects_roots: &roots,
    };
    let hp = HostPath {
        service: Some("app".into()),
        kind: K::Dockerfile,
        path: "../../../etc/Dockerfile".into(),
        base: Some("/fast/docker/web/src".into()),
        read_only: true,
        raw: false,
        optional: false,
    };
    let r = check(&scope, &bind(), &[hp], &fs).remove(0);
    assert_eq!(r.path, "/fast/etc/Dockerfile");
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
