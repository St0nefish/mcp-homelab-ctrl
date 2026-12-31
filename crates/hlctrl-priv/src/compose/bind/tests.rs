//! The bind check and its verdicts, table-driven against a fake filesystem.
//!
//! Every case is judged once ([`check_with`]) and decided three times
//! ([`decide`]), a matrix of callers:
//!
//! - **admin**: everything but a `Keep` finding is admitted, so most rows
//!   read `ok:admin`; a path the project may use on its own keeps its own
//!   rule (`ok:project_local`, `ok:secrets_delivery`, `ok:secrets_source`).
//! - **bare**: a tenant whose allowance is empty: refused whatever is
//!   outside its project, with the rule the judge named.
//! - **granted**: a tenant holding the allowance the table documents
//!   (`granted()`, `kopia_allowance()`, ...): what the allowance admits
//!   reads `ok:allowance:<field>`; what it cannot lift (a `Strict` finding,
//!   the secret checks, a `Keep` finding) reads as for bare.
//!
//! A verdict is written `ok:<rule>` when admitted, the refusal's rule when
//! not.

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::baseline::Baseline;
use crate::compose::decide::{Decision, decide};
use crate::compose::hostfs::Canonical;
use crate::compose::judge::Findings;
use crate::ops::caller::Caller;
use crate::proto::docker_ops::HostPathReport;
use crate::proto::role::{
    AbsPath, Allowance, AllowanceFields, BindClassName, BindGrant, Mode, ProjectSet, Role,
    TenantRole,
};
use crate::proto::types::ServiceName;

/// A filesystem described by tables. Every path is absolute.
#[derive(Default)]
struct FakeFs {
    files: BTreeSet<&'static str>,
    dirs: BTreeSet<&'static str>,
    /// Symlinks only a non-root account could have made.
    untrusted: BTreeSet<&'static str>,
    /// Root-owned symlinks in root-owned directories, and their targets.
    trusted: BTreeMap<&'static str, &'static str>,
    /// Paths whose inspection fails.
    io: BTreeSet<&'static str>,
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
            if self.io.contains(cur.as_str()) {
                return Err(HostFsError::Io(format!("cannot inspect {cur}")));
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
            "/pool1/docker/web/secrets/.env",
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
        io: BTreeSet::new(),
        with_secrets: ["/pool1/docker/web", "/pool1/docker/db", "/pool4/apps/vault"].into(),
        too_large: ["/pool3"].into(),
    }
}

fn np(s: &str) -> NormPath {
    NormPath::parse(s).unwrap()
}

/// The project a check runs for.
struct Env {
    project: ProjectName,
    dir: NormPath,
    files: Vec<NormPath>,
    roots: Vec<NormPath>,
    secrets: Vec<NormPath>,
    ancestors: Vec<NormPath>,
    read: Vec<NormPath>,
}

impl Env {
    fn new(project: &str, dir: &str, files: &[&str], roots: &[&str]) -> Self {
        Self {
            project: ProjectName::parse(project).unwrap(),
            dir: np(dir),
            files: files.iter().map(|f| np(f)).collect(),
            roots: roots.iter().map(|r| np(r)).collect(),
            secrets: Vec::new(),
            ancestors: Vec::new(),
            read: Vec::new(),
        }
    }

    /// The project `web` in `/pool1/docker`, beside two more projects roots.
    fn web() -> Self {
        Self::new(
            "web",
            "/pool1/docker/web",
            &["/pool1/docker/web/compose.yml", "/pool1/docker/web/.env"],
            &["/pool1/docker", "/pool3/apps", "/pool4/apps"],
        )
    }

    /// The `secrets/` directories of the other projects.
    fn secrets(mut self, dirs: &[&str]) -> Self {
        self.secrets = dirs.iter().map(|d| np(d)).collect();
        self
    }

    /// The directories of the project's ancestor projects.
    fn ancestors(mut self, dirs: &[&str]) -> Self {
        self.ancestors = dirs.iter().map(|d| np(d)).collect();
        self
    }

    /// The files the pre-check found compose reading.
    fn read(mut self, files: &[&str]) -> Self {
        self.read = files.iter().map(|d| np(d)).collect();
        self
    }

    fn scope(&self) -> Scope<'_> {
        Scope {
            project: &self.project,
            dir: &self.dir,
            project_files: &self.files,
            projects_roots: &self.roots,
            secrets_dirs: &self.secrets,
            ancestor_dirs: &self.ancestors,
            compose_read: &self.read,
        }
    }

    fn findings(
        &self,
        fs: &FakeFs,
        paths: &[HostPath],
        facts: &BTreeMap<String, ServiceFacts>,
    ) -> Findings {
        Findings::new(check_with(&self.scope(), paths, facts, fs))
    }
}

// ---------------------------------------------------------------------------
// Callers and allowances
// ---------------------------------------------------------------------------

fn admin() -> Caller {
    Caller::of(&Role::Admin)
}

fn tenant(allowance: Allowance) -> Caller {
    Caller::of(&Role::Tenant(Box::new(TenantRole::new(
        ProjectSet::one(ProjectName::parse("web").unwrap()),
        allowance,
    ))))
}

fn bind_grant(source: &str, mode: Mode) -> BindGrant {
    BindGrant {
        source: AbsPath::parse(source).unwrap(),
        mode,
    }
}

fn rw(source: &str) -> BindGrant {
    bind_grant(source, Mode::Rw)
}

fn ro(source: &str) -> BindGrant {
    bind_grant(source, Mode::Ro)
}

fn binds(grants: Vec<BindGrant>) -> AllowanceFields {
    AllowanceFields {
        binds: grants,
        ..AllowanceFields::default()
    }
}

fn allowance(all: AllowanceFields, services: Vec<(&str, AllowanceFields)>) -> Allowance {
    Allowance::from_parts(
        all,
        services
            .into_iter()
            .map(|(s, f)| (ServiceName::parse(s).unwrap(), f)),
    )
}

/// The allowance the main table's `granted` column holds: a node
/// policy's `bind.allow: [/pool1, /pool3]` (`all.binds`, read-write), the
/// `host-metrics` grant of the project (`all.binds`, read-only), the global
/// `hw-transcode` profile (`all.bind_classes: [gpu]`) and the
/// `docker-socket` grant of the service `agent` (`services.agent.binds`).
fn granted() -> Allowance {
    allowance(
        AllowanceFields {
            binds: vec![rw("/pool1"), rw("/pool3"), ro("/proc"), ro("/sys")],
            bind_classes: vec![BindClassName::Gpu],
            ..AllowanceFields::default()
        },
        vec![("agent", binds(vec![rw("/var/run/docker.sock")]))],
    )
}

/// A `backup` profile (`contains_secrets`, read-only) granted to the
/// service `kopia`: read-only binds and `secret_mounts`.
fn kopia_allowance() -> Allowance {
    allowance(
        AllowanceFields::default(),
        vec![(
            "kopia",
            AllowanceFields {
                binds: vec![ro("/pool1"), ro("/pool4"), ro("/pool3")],
                secret_mounts: true,
                ..AllowanceFields::default()
            },
        )],
    )
}

// ---------------------------------------------------------------------------
// Matrix
// ---------------------------------------------------------------------------

/// `ok:<rule>` for an admitted entry, the refusal's rule otherwise, in
/// report order.
fn render(d: &Decision) -> Vec<String> {
    d.reports
        .iter()
        .map(|r| {
            if r.allowed {
                format!("ok:{}", r.rule)
            } else {
                r.rule.clone()
            }
        })
        .collect()
}

fn decided(f: &Findings, caller: &Caller, fs: &FakeFs) -> Decision {
    decide(f, caller, &Baseline::empty(), fs)
}

/// What each caller is told of one check.
#[derive(Debug, PartialEq)]
struct Matrix {
    admin: Vec<String>,
    bare: Vec<String>,
    granted: Vec<String>,
}

fn matrix(f: &Findings, fs: &FakeFs, granted: &Allowance) -> Matrix {
    Matrix {
        admin: render(&decided(f, &admin(), fs)),
        bare: render(&decided(f, &tenant(Allowance::default()), fs)),
        granted: render(&decided(f, &tenant(granted.clone()), fs)),
    }
}

fn strings(s: &[&str]) -> Vec<String> {
    s.iter().map(ToString::to_string).collect()
}

/// Assert the three columns of a multi-path check.
#[track_caller]
fn expect(m: &Matrix, admin: &[&str], bare: &[&str], granted: &[&str]) {
    let want = Matrix {
        admin: strings(admin),
        bare: strings(bare),
        granted: strings(granted),
    };
    assert_eq!(m, &want);
}

// Expectations used by many rows.
const ADMIN: &str = "ok:admin";
const LOCAL: &str = "ok:project_local";
const BINDS: &str = "ok:allowance:binds";
const CLASS: &str = "ok:allowance:bind_classes";

/// The same verdict for every caller (what the project may do on its own,
/// or a `Keep` finding).
const fn everyone(v: &'static str) -> [&'static str; 3] {
    [v; 3]
}

/// An admin is admitted; a tenant is refused with `rule` whatever its
/// allowance holds (a `Strict` finding, a secret check, an item no field
/// names, or a path the allowance does not cover).
const fn tenants_refused(rule: &'static str) -> [&'static str; 3] {
    [ADMIN, rule, rule]
}

/// The rule of a writable mount over a file compose reads.
const COMPOSE_FILE: &str = "writable_contains_compose_file";

/// An admin is admitted, a bare tenant is refused with `rule`, and the
/// granted tenant's `binds` cover the path.
const fn binds_lift(rule: &'static str) -> [&'static str; 3] {
    [ADMIN, rule, BINDS]
}

#[derive(Clone, Copy)]
struct Case {
    name: &'static str,
    service: Option<&'static str>,
    kind: HostPathKind,
    path: &'static str,
    read_only: bool,
    raw: bool,
    optional: bool,
    /// The verdicts for `[admin, bare, granted]`.
    want: [&'static str; 3],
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
    want: [&'static str; 3],
) -> Case {
    Case {
        name,
        service,
        kind,
        path,
        read_only,
        raw: false,
        optional: false,
        want,
    }
}

use HostPathKind as K;

const APP: Option<&str> = Some("app");
const KOPIA: Option<&str> = Some("kopia");

fn host_path(c: &Case) -> HostPath {
    HostPath {
        service: c.service.map(str::to_string),
        kind: c.kind,
        path: c.path.to_string(),
        base: None,
        read_only: c.read_only,
        raw: c.raw,
        optional: c.optional,
        interp: None,
    }
}

/// Run `cases` against `env` for the three callers.
fn run_table(env: &Env, fs: &FakeFs, granted: &Allowance, cases: &[Case]) {
    let mut failures = Vec::new();
    for c in cases {
        let f = env.findings(fs, &[host_path(c)], &BTreeMap::new());
        let m = matrix(&f, fs, granted);
        for (who, got, want) in [
            ("admin", &m.admin, c.want[0]),
            ("bare", &m.bare, c.want[1]),
            ("granted", &m.granted, c.want[2]),
        ] {
            if got.as_slice() != [want] {
                failures.push(format!(
                    "{} [{who}]: {} {} → {got:?}, want {want}",
                    c.name, c.kind, c.path
                ));
            }
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}

/// One path, three verdicts.
fn one(env: &Env, fs: &FakeFs, granted: &Allowance, c: &Case) -> [String; 3] {
    let f = env.findings(fs, &[host_path(c)], &BTreeMap::new());
    let m = matrix(&f, fs, granted);
    [&m.admin, &m.bare, &m.granted].map(|v| v[0].clone())
}

// ---------------------------------------------------------------------------
// The table
// ---------------------------------------------------------------------------

fn cases() -> Vec<Case> {
    vec![
        // What cannot be judged is refused for every caller.
        case(
            "an unresolvable path",
            APP,
            K::VolumeBind,
            "~bob/x",
            false,
            everyone("invalid_path"),
        ),
        case(
            "an empty path",
            APP,
            K::VolumeBind,
            "",
            false,
            everyone("invalid_path"),
        ),
        // The secrets rule.
        case(
            "own secrets via env_file",
            APP,
            K::EnvFile,
            "/pool1/docker/web/secrets/db.env",
            true,
            everyone("ok:secrets_delivery"),
        ),
        case(
            "own secrets via compose secrets",
            None,
            K::SecretFile,
            "/pool1/docker/web/secrets/db",
            true,
            everyone("ok:secrets_delivery"),
        ),
        case(
            "relative own secret",
            None,
            K::SecretFile,
            "./secrets/db",
            true,
            everyone("ok:secrets_delivery"),
        ),
        // Another project's secrets: no allowance field names them.
        case(
            "other project's secrets via env_file",
            APP,
            K::EnvFile,
            "/pool1/docker/db/secrets/creds.env",
            true,
            tenants_refused("floor:foreign_secret"),
        ),
        case(
            "other project's secrets via compose secrets",
            None,
            K::SecretFile,
            "/pool1/docker/db/secrets/password",
            true,
            tenants_refused("floor:foreign_secret"),
        ),
        case(
            "other project's secrets via configs",
            None,
            K::ConfigFile,
            "/pool1/docker/db/secrets/password",
            true,
            tenants_refused("floor:foreign_secret"),
        ),
        case(
            "other project's secrets by a relative path",
            None,
            K::SecretFile,
            "../db/secrets/password",
            true,
            tenants_refused("floor:foreign_secret"),
        ),
        case(
            "a secrets/ deeper in the project's own tree",
            APP,
            K::EnvFile,
            "./data/secrets/x.env",
            true,
            tenants_refused("floor:foreign_secret"),
        ),
        // What compose interpolates from the project's own `secrets/` reaches
        // the rendered config, whose every output is scrubbed of the
        // project's set: admitted for every caller. From another project's
        // `secrets/` its values are outside that set: refused for every caller.
        case(
            "own secrets via include env_file",
            None,
            K::IncludeEnvFile,
            "/pool1/docker/web/secrets/db.env",
            true,
            everyone("ok:secrets_source"),
        ),
        case(
            "other project's secrets via include env_file",
            None,
            K::IncludeEnvFile,
            "/pool1/docker/db/secrets/creds.env",
            true,
            everyone("secrets_interpolation"),
        ),
        case(
            "a dotenv inside secrets",
            None,
            K::Dotenv,
            "./secrets/.env",
            true,
            everyone("ok:secrets_source"),
        ),
        case(
            "a project-local include env_file",
            None,
            K::IncludeEnvFile,
            "./app.env",
            true,
            everyone(LOCAL),
        ),
        // A secrets directory is never a bind source for a tenant, whatever
        // its binds cover: the secret checks are not lifted by the item.
        case(
            "other project's secrets via a bind",
            APP,
            K::VolumeBind,
            "/pool1/docker/db/secrets",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "a file in other secrets via a bind",
            APP,
            K::VolumeBind,
            "/pool1/docker/db/secrets/creds.env",
            true,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "own secrets dir via a bind",
            APP,
            K::VolumeBind,
            "./secrets",
            true,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "SECRETS in any case",
            APP,
            K::VolumeBind,
            "./SeCrEtS/x",
            true,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "own secrets via a device",
            APP,
            K::Device,
            "/pool1/docker/web/secrets/db",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "secrets as a build context",
            APP,
            K::BuildContext,
            "./secrets",
            true,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "a directory in secrets via env_file",
            APP,
            K::EnvFile,
            "./secrets",
            true,
            tenants_refused("not_regular_file"),
        ),
        // Other projects.
        case(
            "other project's directory itself",
            APP,
            K::VolumeBind,
            "/pool1/docker/db",
            false,
            binds_lift("floor:other_project"),
        ),
        case(
            "other project's dir without secrets/",
            APP,
            K::VolumeBind,
            "/pool1/docker/nosec",
            false,
            binds_lift("floor:other_project"),
        ),
        case(
            "other project's compose file",
            APP,
            K::VolumeBind,
            "/pool1/docker/db/compose.yml",
            true,
            binds_lift("floor:other_project"),
        ),
        case(
            "other project's .env via env_file",
            APP,
            K::EnvFile,
            "/pool1/docker/db/.env",
            true,
            binds_lift("floor:other_project"),
        ),
        case(
            "a data dir of a project with secrets/",
            APP,
            K::VolumeBind,
            "/pool1/docker/db/data",
            false,
            binds_lift("not_allowed"),
        ),
        case(
            "a data dir of a project without secrets/",
            APP,
            K::VolumeBind,
            "/pool1/docker/nosec/data",
            false,
            binds_lift("not_allowed"),
        ),
        case(
            "the docker root as a build context holds secrets/",
            APP,
            K::BuildContext,
            "/pool1/docker",
            true,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "a projects root with no secrets/",
            APP,
            K::VolumeBind,
            "/pool3/apps",
            true,
            binds_lift("not_allowed"),
        ),
        case(
            "above a projects root, too large to scan",
            APP,
            K::VolumeBind,
            "/pool3",
            true,
            tenants_refused("floor:scan_limit"),
        ),
        // The project directory floor: no allowance lifts it.
        case(
            "bind of ./",
            APP,
            K::VolumeBind,
            "./",
            false,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "bind of .",
            APP,
            K::VolumeBind,
            ".",
            false,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "bind of the rendered project dir (${PWD})",
            APP,
            K::VolumeBind,
            "/pool1/docker/web",
            false,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "bind of the project dir, trailing slash",
            APP,
            K::VolumeBind,
            "/pool1/docker/web/",
            true,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "bind of the parent",
            APP,
            K::VolumeBind,
            "../",
            false,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "bind of the docker root",
            APP,
            K::VolumeBind,
            "/pool1/docker",
            false,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "bind of /pool1",
            APP,
            K::VolumeBind,
            "/pool1",
            true,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "bind of /",
            APP,
            K::VolumeBind,
            "/",
            true,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "driver_opts bind of the project dir",
            APP,
            K::VolumeDriverOpts,
            "/pool1/docker/web",
            false,
            tenants_refused("floor:project_dir"),
        ),
        // A project file: read-only it cannot change the next render and is
        // the project's own; writable, it is `floor:project_file`, and the
        // writable mount covers a file compose reads too.
        case(
            "read-only bind of the compose file",
            APP,
            K::VolumeBind,
            "./compose.yml",
            true,
            everyone(LOCAL),
        ),
        case(
            "read-only bind of .env",
            APP,
            K::VolumeBind,
            "./.env",
            true,
            everyone(LOCAL),
        ),
        case(
            "writable bind of the compose file",
            APP,
            K::VolumeBind,
            "./compose.yml",
            false,
            tenants_refused("floor:project_file"),
        ),
        case(
            "writable bind of .env",
            APP,
            K::VolumeBind,
            "./.env",
            false,
            tenants_refused("floor:project_file"),
        ),
        case(
            "bind of ./data",
            APP,
            K::VolumeBind,
            "./data",
            false,
            everyone(LOCAL),
        ),
        case(
            "bind of a new ./sub dir",
            APP,
            K::VolumeBind,
            "./new/sub",
            false,
            everyone(LOCAL),
        ),
        // Container refs, label files, optional env files.
        case(
            "volumes_from another container",
            APP,
            K::VolumesFrom,
            "container:other",
            false,
            tenants_refused("container_ref"),
        ),
        case(
            "a label file in secrets/ is not a delivery",
            APP,
            K::LabelFile,
            "./secrets/db.env",
            true,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "a label file in the project",
            APP,
            K::LabelFile,
            "./app.env",
            true,
            everyone(LOCAL),
        ),
        case(
            "a label file behind an untrusted symlink",
            APP,
            K::LabelFile,
            "./link/x",
            true,
            tenants_refused("symlink"),
        ),
        case(
            "a required env_file missing from secrets/",
            APP,
            K::EnvFile,
            "./secrets/missing.env",
            true,
            tenants_refused("not_regular_file"),
        ),
        optional(case(
            "an optional env_file missing from secrets/",
            APP,
            K::EnvFile,
            "./secrets/missing.env",
            true,
            everyone("ok:secrets_delivery"),
        )),
        optional(case(
            "an optional env_file that is a directory",
            APP,
            K::EnvFile,
            "./secrets",
            true,
            tenants_refused("not_regular_file"),
        )),
        optional(case(
            "an optional env_file still obeys the path rules",
            APP,
            K::EnvFile,
            "/etc/missing.env",
            true,
            tenants_refused("not_allowed"),
        )),
        // Secret-looking file names are application data.
        case(
            "traefik's ./letsencrypt holding acme.json",
            Some("traefik"),
            K::VolumeBind,
            "./letsencrypt",
            false,
            everyone(LOCAL),
        ),
        case(
            "acme.json bound as a file",
            Some("traefik"),
            K::VolumeBind,
            "./letsencrypt/acme.json",
            false,
            everyone(LOCAL),
        ),
        case(
            "a .key file bound",
            APP,
            K::VolumeBind,
            "./certs/server.key",
            true,
            everyone(LOCAL),
        ),
        case(
            "a .key file via compose secrets",
            None,
            K::SecretFile,
            "./certs/server.key",
            true,
            everyone(LOCAL),
        ),
        case(
            "a .pem outside the project via secrets",
            None,
            K::SecretFile,
            "/pool1/ssl/x.pem",
            true,
            binds_lift("not_allowed"),
        ),
        case(
            "an id_rsa via env_file",
            APP,
            K::EnvFile,
            "./id_rsa",
            true,
            everyone(LOCAL),
        ),
        // Paths outside the project: only a covering allowance entry admits.
        case(
            "the docker data root",
            APP,
            K::VolumeBind,
            "/var/lib/docker",
            true,
            tenants_refused("not_allowed"),
        ),
        case(
            "/etc",
            APP,
            K::VolumeBind,
            "/etc",
            true,
            tenants_refused("not_allowed"),
        ),
        case(
            "/etc/shadow env_file",
            APP,
            K::EnvFile,
            "/etc/shadow",
            true,
            tenants_refused("not_allowed"),
        ),
        case(
            "a binds subtree",
            APP,
            K::VolumeBind,
            "/pool1/media",
            false,
            binds_lift("not_allowed"),
        ),
        case(
            "absolute env_file elsewhere",
            APP,
            K::EnvFile,
            "/srv/conf/x.env",
            true,
            tenants_refused("not_allowed"),
        ),
        case(
            "absolute env_file under a binds entry",
            APP,
            K::EnvFile,
            "/pool1/conf/x.env",
            true,
            binds_lift("not_allowed"),
        ),
        case(
            "/dev/dri via the gpu class",
            APP,
            K::Device,
            "/dev/dri",
            false,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "a node under /dev/dri via the gpu class",
            APP,
            K::Device,
            "/dev/dri/renderD128",
            false,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "/dev/sda",
            APP,
            K::Device,
            "/dev/sda",
            false,
            tenants_refused("not_allowed"),
        ),
        case(
            "a device is never under binds",
            APP,
            K::Device,
            "/pool1/media/dev",
            false,
            tenants_refused("not_allowed"),
        ),
        case(
            "docker.sock without a grant",
            APP,
            K::VolumeBind,
            "/var/run/docker.sock",
            false,
            tenants_refused("not_allowed"),
        ),
        case(
            "docker.sock via the service's binds",
            Some("agent"),
            K::VolumeBind,
            "/var/run/docker.sock",
            false,
            binds_lift("not_allowed"),
        ),
        case(
            "docker.sock by its real path via the service's binds",
            Some("agent"),
            K::VolumeBind,
            "/run/docker.sock",
            true,
            binds_lift("not_allowed"),
        ),
        case(
            "a read-only bind entry used rw",
            APP,
            K::VolumeBind,
            "/proc",
            false,
            tenants_refused("not_allowed"),
        ),
        case(
            "a read-only bind entry used ro",
            APP,
            K::VolumeBind,
            "/proc",
            true,
            binds_lift("not_allowed"),
        ),
        case(
            "driver_opts bind outside",
            APP,
            K::VolumeDriverOpts,
            "/srv/data",
            false,
            tenants_refused("not_allowed"),
        ),
        case(
            "driver_opts bind inside",
            APP,
            K::VolumeDriverOpts,
            "./data",
            false,
            everyone(LOCAL),
        ),
        case(
            "existing volume bound to /etc",
            APP,
            K::VolumeExisting,
            "/etc",
            false,
            tenants_refused("not_allowed"),
        ),
        // Build.
        case(
            "build context outside the project",
            APP,
            K::BuildContext,
            "/opt/src",
            true,
            tenants_refused("not_allowed"),
        ),
        case(
            "build context . with secrets/",
            APP,
            K::BuildContext,
            ".",
            true,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "build context of /",
            APP,
            K::BuildContext,
            "/",
            true,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "build ssh key outside",
            APP,
            K::BuildSsh,
            "/root/.ssh/id_ed25519",
            true,
            tenants_refused("not_allowed"),
        ),
        // Symlinks and the pre-check: an admin is admitted what a tenant is
        // refused whatever it holds.
        case(
            "a symlinked .env",
            None,
            K::Dotenv,
            "/pool1/docker/web/sub/.env",
            true,
            tenants_refused("symlink"),
        ),
        case(
            "a symlink inside the project",
            APP,
            K::VolumeBind,
            "./link/x",
            false,
            tenants_refused("symlink"),
        ),
        case(
            "a regular compose file",
            None,
            K::ComposeFile,
            "./compose.yml",
            true,
            everyone(LOCAL),
        ),
        case(
            "a compose file that is a directory",
            None,
            K::ComposeFile,
            "./data",
            true,
            tenants_refused("not_regular_file"),
        ),
        // Compose-read files. An `include` or `extends` outside the project
        // is refused for a tenant whatever its binds cover.
        case(
            "include outside the project",
            None,
            K::Include,
            "../../shared/compose.yml",
            true,
            tenants_refused("outside_project"),
        ),
        case(
            "include of another project's compose file",
            None,
            K::Include,
            "../db/compose.yml",
            true,
            tenants_refused("floor:other_project"),
        ),
        case(
            "include inside the project",
            None,
            K::Include,
            "./more.yml",
            true,
            everyone(LOCAL),
        ),
        case(
            "extends of /etc",
            APP,
            K::Extends,
            "/etc/x.yml",
            true,
            tenants_refused("outside_project"),
        ),
        // Floor paths. A snapshot path has no rule of its own: it is judged
        // as any other source.
        case(
            "a snapshot directory in the project",
            APP,
            K::VolumeBind,
            "./data/.zfs/snapshot",
            true,
            everyone(LOCAL),
        ),
        case(
            "a snapshot directory outside the project",
            APP,
            K::VolumeBind,
            "/pool1/media/.zfs/snapshot/s",
            true,
            binds_lift("not_allowed"),
        ),
        // Docker's state is behind the floor whatever `binds` cover; only
        // the docker-state class is a way past it.
        case(
            "docker/system under a covering binds entry",
            APP,
            K::VolumeBind,
            "/pool1/docker/system/x",
            true,
            tenants_refused("floor:docker_system"),
        ),
    ]
}

#[test]
fn the_table() {
    run_table(&Env::web(), &fs(), &granted(), &cases());
}

/// The whole-pool exception: `secret_mounts` with read-only `binds`, granted
/// to the one service `kopia` (a `contains_secrets` profile). Its
/// mounts are judged by the wide trail; every other service, every
/// read-write mount and every other kind of path is judged as before.
fn kopia_cases() -> Vec<Case> {
    vec![
        case(
            "kopia binds /pool1:ro",
            KOPIA,
            K::VolumeBind,
            "/pool1",
            true,
            binds_lift("floor:project_dir"),
        ),
        case(
            "kopia binds /pool4:ro, which holds secrets/",
            KOPIA,
            K::VolumeBind,
            "/pool4",
            true,
            binds_lift("floor:secret_dir"),
        ),
        case(
            "kopia binds /pool3:ro, too large to scan",
            KOPIA,
            K::VolumeBind,
            "/pool3",
            true,
            binds_lift("floor:scan_limit"),
        ),
        case(
            "kopia binds /pool1 rw",
            KOPIA,
            K::VolumeBind,
            "/pool1",
            false,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "kopia binds /pool4 rw",
            KOPIA,
            K::VolumeBind,
            "/pool4",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "another service binds /pool4:ro",
            APP,
            K::VolumeBind,
            "/pool4",
            true,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "another service binds /pool1:ro",
            APP,
            K::VolumeBind,
            "/pool1",
            true,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "kopia still may not bind its project dir",
            KOPIA,
            K::VolumeBind,
            "/pool1/docker/web",
            true,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "kopia still may not bind a secrets dir",
            KOPIA,
            K::VolumeBind,
            "/pool1/docker/db/secrets",
            true,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "kopia's allowance is no build context",
            KOPIA,
            K::BuildContext,
            "/pool4",
            true,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "kopia's allowance is no device",
            KOPIA,
            K::Device,
            "/pool1",
            true,
            tenants_refused("floor:project_dir"),
        ),
    ]
}

#[test]
fn a_read_only_secret_mounts_allowance_admits_the_whole_pool_for_its_service() {
    // The granted column is the wide trail where `binds` cover the mount: it
    // reads `ok:allowance:binds` where bare is refused by a secret check the
    // wide trail skips.
    run_table(&Env::web(), &fs(), &kopia_allowance(), &kopia_cases());
}

#[test]
fn a_build_context_of_the_project_dir_without_secrets_is_local() {
    let fs = fs();
    let env = Env::new("nosec", "/pool1/docker/nosec", &[], &["/pool1/docker"]);
    let hp = HostPath::new(Some("app"), K::BuildContext, ".", true);
    // The project's own directory is judged by whether it holds a
    // `secrets/` now; `nosec` does not.
    let m = matrix(&env.findings(&fs, &[hp], &BTreeMap::new()), &fs, &granted());
    expect(&m, &[LOCAL], &[LOCAL], &[LOCAL]);
}

#[test]
fn raw_interpolation_is_refused_for_a_tenant_and_reported_as_written() {
    let fs = fs();
    let mut c = case(
        "interpolated",
        APP,
        K::EnvFile,
        "${CONF}/x.env",
        true,
        tenants_refused("interpolated"),
    );
    c.raw = true;
    let env = Env::web();
    assert_eq!(one(&env, &fs, &granted(), &c), c.want);
    let f = env.findings(&fs, &[host_path(&c)], &BTreeMap::new());
    for caller in [admin(), tenant(Allowance::default()), tenant(granted())] {
        let d = decided(&f, &caller, &fs);
        assert_eq!(d.reports[0].path, "${CONF}/x.env");
    }
}

#[test]
fn a_dockerfile_resolves_against_its_context() {
    let fs = fs();
    let env = Env::new("web", "/pool1/docker/web", &[], &["/pool1/docker"]);
    let hp = HostPath {
        service: Some("app".into()),
        kind: K::Dockerfile,
        path: "../../../etc/Dockerfile".into(),
        base: Some("/pool1/docker/web/src".into()),
        read_only: true,
        raw: false,
        optional: false,
        interp: None,
    };
    let f = env.findings(&fs, &[hp], &BTreeMap::new());
    for (caller, want) in [
        (admin(), ADMIN),
        (tenant(Allowance::default()), "not_allowed"),
        (tenant(granted()), BINDS),
    ] {
        let d = decided(&f, &caller, &fs);
        assert_eq!(d.reports[0].path, "/pool1/etc/Dockerfile");
        assert_eq!(render(&d), [want]);
    }
}

/// The refusals and the `bind_denied` error name everything; a tenant's
/// refusal of an out-of-scope item carries the item, any other refusal none.
#[test]
fn refusals_and_the_denied_error_name_everything() {
    let fs = fs();
    let env = Env::web();
    let paths = [
        HostPath::new(Some("app"), K::VolumeBind, "/etc", false),
        HostPath::new(Some("app"), K::VolumeBind, "./data", false),
    ];
    let f = env.findings(&fs, &paths, &BTreeMap::new());
    let d = decided(&f, &tenant(Allowance::default()), &fs);
    assert_eq!(d.refusals.len(), 1);
    assert!(d.refused());
    assert_eq!(
        d.refusals[0].item,
        Some(Item::Bind {
            source: "/etc".into(),
            rw: true
        })
    );
    let e = denied(d.refusals);
    assert_eq!(e.kind, crate::proto::error::ErrorKind::BindDenied);
    assert!(
        e.message
            .contains("service app: volume_bind /etc (not_allowed; lift: allowance:binds)"),
        "{}",
        e.message
    );
    assert_eq!(e.data["violations"][0]["rule"], "not_allowed");
    assert_eq!(e.data["violations"][0]["kind"], "volume_bind");
    assert_eq!(e.data["violations"][0]["lift"], "allowance:binds");
    // An admin is refused nothing of this.
    assert!(!decided(&f, &admin(), &fs).refused());
}

/// Which item a tenant's refusal carries: the item the judge named for an
/// out-of-scope finding; none for `Keep` and `Strict`; the same wherever
/// the refusal came from.
#[test]
fn a_tenant_refusal_carries_the_out_of_scope_item() {
    let fs = fs();
    let env = Env::web();
    let item = |kind, path: &str, ro| {
        let f = env.findings(
            &fs,
            &[HostPath::new(Some("app"), kind, path, ro)],
            &BTreeMap::new(),
        );
        let d = decided(&f, &tenant(Allowance::default()), &fs);
        assert_eq!(d.refusals.len(), 1, "{path}");
        d.refusals[0].item.clone()
    };
    assert_eq!(
        item(K::VolumeBind, "/var/run/docker.sock", false),
        Some(Item::Bind {
            source: "/run/docker.sock".into(),
            rw: true
        })
    );
    assert_eq!(
        item(K::Device, "/dev/sda", false),
        Some(Item::Device {
            name: "/dev/sda".into()
        })
    );
    assert_eq!(
        item(K::BuildContext, "/opt/src", true),
        Some(Item::BuildContext {
            path: "/opt/src".into()
        })
    );
    assert_eq!(
        item(K::VolumesFrom, "container:other", false),
        Some(Item::ContainerRef {
            name: "other".into()
        })
    );
    assert_eq!(
        item(K::Include, "../../shared/compose.yml", true),
        Some(Item::Include {
            path: "/pool1/shared/compose.yml".into()
        })
    );
    assert_eq!(
        item(K::EnvFile, "/pool1/docker/db/secrets/creds.env", true),
        Some(Item::ForeignSecret {
            path: "/pool1/docker/db/secrets/creds.env".into()
        })
    );
    // A project-directory floor names the item too (and `Strict` and `Keep`
    // none).
    assert_eq!(
        item(K::VolumeBind, "/pool1", true),
        Some(Item::Bind {
            source: "/pool1".into(),
            rw: false
        })
    );
    assert_eq!(item(K::VolumeBind, "./link/x", false), None);
    assert_eq!(item(K::VolumeBind, "~bob/x", false), None);
}

/// An I/O failure while inspecting a path is refused for every caller.
#[test]
fn an_io_failure_is_refused_for_every_caller() {
    let mut fs = fs();
    fs.io.insert("/pool1/docker/web/data");
    let env = Env::web();
    for kind in [K::VolumeBind, K::EnvFile, K::BuildContext] {
        let hp = HostPath::new(Some("app"), kind, "./data", true);
        let m = matrix(&env.findings(&fs, &[hp], &BTreeMap::new()), &fs, &granted());
        expect(&m, &["io"], &["io"], &["io"]);
    }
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
// The allowance: subsumption, per-service entries, any image
// ---------------------------------------------------------------------------

/// An `rw` entry admits a read-only mount; an `ro` entry does not admit a
/// writable one; the entry covers its source and everything beneath it.
#[test]
fn rw_subsumes_ro_for_binds() {
    let fs = fs();
    let env = Env::web();
    let verdict = |a: &Allowance, path: &str, ro: bool| {
        let hp = HostPath::new(APP, K::VolumeBind, path, ro);
        let f = env.findings(&fs, &[hp], &BTreeMap::new());
        render(&decided(&f, &tenant(a.clone()), &fs)).remove(0)
    };
    let rw_a = allowance(binds(vec![rw("/pool1/media")]), vec![]);
    let ro_a = allowance(binds(vec![ro("/pool1/media")]), vec![]);
    for path in ["/pool1/media", "/pool1/media/films"] {
        assert_eq!(verdict(&rw_a, path, false), BINDS, "{path}");
        assert_eq!(verdict(&rw_a, path, true), BINDS, "{path}");
        assert_eq!(verdict(&ro_a, path, true), BINDS, "{path}");
        assert_eq!(verdict(&ro_a, path, false), "not_allowed", "{path}");
    }
    // Beside the source, or above it: not covered.
    for path in ["/pool1/mediaX", "/pool1/other", "/pool1"] {
        assert_eq!(verdict(&rw_a, path, true), tenant_rule(path), "{path}");
    }
    // The admin needs no entry.
    let hp = HostPath::new(APP, K::VolumeBind, "/pool1/media", false);
    let f = env.findings(&fs, &[hp], &BTreeMap::new());
    assert_eq!(render(&decided(&f, &admin(), &fs)), [ADMIN]);

    fn tenant_rule(path: &str) -> &'static str {
        if path == "/pool1" {
            "floor:project_dir"
        } else {
            "not_allowed"
        }
    }
}

/// A service's own allowance entry adds to `all`, for that service only.
#[test]
fn a_service_entry_applies_to_its_service_only() {
    let fs = fs();
    let env = Env::web();
    let a = allowance(
        binds(vec![rw("/pool3")]),
        vec![("worker", binds(vec![rw("/pool1/media")]))],
    );
    let paths = [
        HostPath::new(Some("worker"), K::VolumeBind, "/pool1/media", false),
        HostPath::new(Some("other"), K::VolumeBind, "/pool1/media", false),
        HostPath::new(Some("worker"), K::VolumeBind, "/pool3/apps", false),
        HostPath::new(Some("other"), K::VolumeBind, "/pool3/apps", false),
    ];
    let f = env.findings(&fs, &paths, &BTreeMap::new());
    assert_eq!(
        render(&decided(&f, &tenant(a), &fs)),
        [BINDS, "not_allowed", BINDS, BINDS]
    );
    assert_eq!(
        render(&decided(&f, &admin(), &fs)),
        [ADMIN, ADMIN, ADMIN, ADMIN]
    );
}

/// An allowance entry admits its items whatever image the service runs: a
/// registry tag, another tag of it, a digest reference, a local build, or
/// no image at all. Nothing in the check reads the image (AGENTS.md, "Image
/// Tags: The Owner's Policy").
#[test]
fn an_allowance_admits_whatever_image_the_service_runs() {
    let fs = fs();
    let env = Env::web();
    let a = allowance(
        AllowanceFields::default(),
        vec![("app", binds(vec![rw("/pool1/media")]))],
    );
    let paths = [
        HostPath::new(Some("app"), K::VolumeBind, "/pool1/media", false),
        HostPath::new(Some("app"), K::VolumeBind, "./data", false),
    ];
    for (image, build) in [
        (Some("ghcr.io/example/backup:1"), false),
        (Some("ghcr.io/example/backup:2"), false),
        (Some("ghcr.io/example/backup@sha256:0123"), false),
        (Some("someone/else:latest"), false),
        (Some("web-app"), true),
        (None, false),
    ] {
        let facts = BTreeMap::from([(
            "app".to_string(),
            ServiceFacts {
                image: image.map(str::to_string),
                build,
                image_built: build,
                ..ServiceFacts::default()
            },
        )]);
        let f = env.findings(&fs, &paths, &facts);
        assert_eq!(
            render(&decided(&f, &tenant(a.clone()), &fs)),
            [BINDS, LOCAL],
            "{image:?}"
        );
        assert_eq!(render(&decided(&f, &admin(), &fs)), [ADMIN, LOCAL]);
    }
}

// ---------------------------------------------------------------------------
// Classes and socket proxies
// ---------------------------------------------------------------------------

/// Every class enabled for every service of the project.
fn all_classes() -> Allowance {
    allowance(
        AllowanceFields {
            bind_classes: vec![
                BindClassName::Gpu,
                BindClassName::HostMetrics,
                BindClassName::HostLogs,
            ],
            ..AllowanceFields::default()
        },
        vec![],
    )
}

#[test]
fn classes_admit_their_paths_and_nothing_else() {
    let fs = fs();
    let env = Env::web();
    let class_cases = vec![
        // gpu: devices only, read-write.
        case(
            "gpu /dev/dri",
            APP,
            K::Device,
            "/dev/dri",
            false,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "gpu render node",
            APP,
            K::Device,
            "/dev/dri/renderD128",
            false,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "gpu /dev/kfd",
            APP,
            K::Device,
            "/dev/kfd",
            false,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "gpu /dev/nvidia0",
            APP,
            K::Device,
            "/dev/nvidia0",
            false,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "gpu /dev/nvidiactl",
            APP,
            K::Device,
            "/dev/nvidiactl",
            false,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "gpu nvidia-caps",
            APP,
            K::Device,
            "/dev/nvidia-caps/nvidia-cap1",
            false,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "a gpu path as a mount",
            APP,
            K::VolumeBind,
            "/dev/dri",
            false,
            tenants_refused("not_allowed"),
        ),
        // Raw disks are in no class.
        case(
            "/dev/sda",
            APP,
            K::Device,
            "/dev/sda",
            false,
            tenants_refused("not_allowed"),
        ),
        case(
            "/dev/nvme0n1",
            APP,
            K::Device,
            "/dev/nvme0n1",
            false,
            tenants_refused("not_allowed"),
        ),
        case(
            "/dev/disk/by-id",
            APP,
            K::Device,
            "/dev/disk/by-id/ata-x",
            false,
            tenants_refused("not_allowed"),
        ),
        case(
            "/dev/nvidia without an index",
            APP,
            K::Device,
            "/dev/nvidia",
            false,
            tenants_refused("not_allowed"),
        ),
        // host-metrics: exact paths, read-only, not as devices.
        case(
            "host-metrics /proc",
            APP,
            K::VolumeBind,
            "/proc",
            true,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "host-metrics /sys",
            APP,
            K::VolumeBind,
            "/sys",
            true,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "host-metrics /sys/fs/cgroup",
            APP,
            K::VolumeBind,
            "/sys/fs/cgroup",
            true,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "host-metrics /run/udev",
            APP,
            K::VolumeBind,
            "/run/udev",
            true,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "host-metrics /etc/os-release",
            APP,
            K::VolumeBind,
            "/etc/os-release",
            true,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "host-metrics textfile",
            APP,
            K::VolumeBind,
            "/var/lib/node_exporter/textfile",
            true,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "host-metrics /etc/machine-id",
            APP,
            K::VolumeBind,
            "/etc/machine-id",
            true,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "host-metrics /proc used rw",
            APP,
            K::VolumeBind,
            "/proc",
            false,
            tenants_refused("not_allowed"),
        ),
        case(
            "host-metrics /etc/machine-id used rw",
            APP,
            K::VolumeBind,
            "/etc/machine-id",
            false,
            tenants_refused("not_allowed"),
        ),
        case(
            "/proc/1",
            APP,
            K::VolumeBind,
            "/proc/1",
            true,
            tenants_refused("not_allowed"),
        ),
        case(
            "/etc",
            APP,
            K::VolumeBind,
            "/etc",
            true,
            tenants_refused("not_allowed"),
        ),
        case(
            "/etc/shadow",
            APP,
            K::VolumeBind,
            "/etc/shadow",
            true,
            tenants_refused("not_allowed"),
        ),
        case(
            "/proc as a device",
            APP,
            K::Device,
            "/proc",
            false,
            tenants_refused("not_allowed"),
        ),
        case(
            "/etc/os-release as an env_file",
            APP,
            K::EnvFile,
            "/etc/os-release",
            true,
            tenants_refused("not_allowed"),
        ),
        // host-logs.
        case(
            "host-logs journal",
            APP,
            K::VolumeBind,
            "/var/log/journal",
            true,
            [ADMIN, "not_allowed", CLASS],
        ),
        case(
            "host-logs journal used rw",
            APP,
            K::VolumeBind,
            "/var/log/journal",
            false,
            tenants_refused("not_allowed"),
        ),
        case(
            "/var/log",
            APP,
            K::VolumeBind,
            "/var/log",
            true,
            tenants_refused("not_allowed"),
        ),
        // The docker socket is no class's.
        case(
            "the docker socket",
            APP,
            K::VolumeBind,
            "/var/run/docker.sock",
            true,
            tenants_refused("not_allowed"),
        ),
    ];
    run_table(&env, &fs, &all_classes(), &class_cases);
}

/// A class is an allowance at rule 7: a symlink and a secrets directory
/// still refuse a tenant holding the class.
#[test]
fn symlinks_and_secret_floors_win_over_classes() {
    let mut fs = fs();
    fs.untrusted.insert("/run/udev");
    fs.trusted
        .insert("/var/log/journal", "/pool1/docker/db/secrets");
    let env = Env::web();
    let rows = vec![
        case(
            "a symlinked class path",
            APP,
            K::VolumeBind,
            "/run/udev",
            true,
            tenants_refused("symlink"),
        ),
        case(
            "a class path that lies in a secrets dir",
            APP,
            K::VolumeBind,
            "/var/log/journal",
            true,
            tenants_refused("floor:secret_dir"),
        ),
    ];
    run_table(&env, &fs, &all_classes(), &rows);
}

/// A class path that resolves under `docker/system` is refused by the floor:
/// only the docker-state class is a way past it.
#[test]
fn a_class_path_resolving_under_docker_system_is_refused() {
    let mut fs = fs();
    fs.trusted
        .insert("/var/lib/node_exporter", "/pool1/docker/system");
    let env = Env::web();
    let row = case(
        "host-metrics textfile that is docker/system",
        APP,
        K::VolumeBind,
        "/var/lib/node_exporter/textfile",
        true,
        tenants_refused("floor:docker_system"),
    );
    run_table(&env, &fs, &all_classes(), &[row]);
}

/// `bind_classes: [docker_state]`, for the one service it is granted to:
/// docker's read-only image and container state, everything else under
/// `docker/system` stays behind the floor, and every other rule still
/// applies.
#[test]
fn docker_state_sets_only_the_docker_system_floor_aside() {
    let mut fs = fs();
    fs.untrusted.insert("/pool1/docker/system/image/link");
    fs.trusted.insert(
        "/pool1/docker/system/image/moved",
        "/pool1/docker/system/volumes",
    );
    let a = allowance(
        AllowanceFields::default(),
        vec![(
            "cadvisor",
            AllowanceFields {
                bind_classes: vec![BindClassName::DockerState],
                ..AllowanceFields::default()
            },
        )],
    );
    let image = "/pool1/docker/system/image/zfs/layerdb";
    let containers = "/pool1/docker/system/containers/abc";
    let floor = tenants_refused("floor:docker_system");
    let state = [ADMIN, "floor:docker_system", CLASS];
    let cad = Some("cadvisor");
    let rows = vec![
        case("image state", cad, K::VolumeBind, image, true, state),
        case(
            "container state",
            cad,
            K::VolumeBind,
            containers,
            true,
            state,
        ),
        case(
            "container state via driver_opts",
            cad,
            K::VolumeDriverOpts,
            containers,
            true,
            state,
        ),
        // Read-write, a device, or another service: the floor.
        case("read-write", cad, K::VolumeBind, image, false, floor),
        case("a device", cad, K::Device, image, false, floor),
        case("another service", APP, K::VolumeBind, image, true, floor),
        // Not image or container state: the floor.
        case(
            "volumes",
            cad,
            K::VolumeBind,
            "/pool1/docker/system/volumes/x",
            true,
            floor,
        ),
        case(
            "overlay2",
            cad,
            K::VolumeBind,
            "/pool1/docker/system/overlay2",
            true,
            floor,
        ),
        case(
            "the system dir itself",
            cad,
            K::VolumeBind,
            "/pool1/docker/system",
            true,
            floor,
        ),
        // Symlinks still win.
        case(
            "an untrusted symlink",
            cad,
            K::VolumeBind,
            "/pool1/docker/system/image/link/x",
            true,
            tenants_refused("symlink"),
        ),
        // Both the path as written and its real path must be image or
        // container state.
        case(
            "a state path that resolves to volumes",
            cad,
            K::VolumeBind,
            "/pool1/docker/system/image/moved/x",
            true,
            floor,
        ),
        // A snapshot path has no rule of its own.
        case(
            "a snapshot of image state",
            cad,
            K::VolumeBind,
            "/pool1/docker/system/image/.zfs/snapshot/s",
            true,
            state,
        ),
    ];
    run_table(&Env::web(), &fs, &a, &rows);
}

/// A `devices:` entry that is not an absolute path is a CDI device name,
/// not a host path: extraction makes it a device request, and a device path
/// that is not absolute never resolves beneath the project directory.
#[test]
fn a_cdi_device_name_is_no_project_local_path() {
    let fs = fs();
    let env = Env::web();
    for a in [granted(), all_classes()] {
        for name in [
            "nvidia.com/gpu=0",
            "nvidia.com/gpu=all",
            "cdi:vendor.com/class=0",
            "cdi",
            "dev/dri",
            "./dev/dri",
        ] {
            let hp = HostPath::new(APP, K::Device, name, false);
            let m = matrix(&env.findings(&fs, &[hp], &BTreeMap::new()), &fs, &a);
            expect(&m, &["invalid_path"], &["invalid_path"], &["invalid_path"]);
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
    let m = matrix(&env.findings(&fs, &r.host_paths, &r.facts), &fs, &granted());
    for v in [&m.admin, &m.bare, &m.granted] {
        assert!(!v.iter().any(|v| v == LOCAL), "{v:?}");
    }
}

fn proxy(env: &[(&str, &str)]) -> ServiceFacts {
    ServiceFacts {
        image: Some("tecnativa/docker-socket-proxy".into()),
        environment: env
            .iter()
            .map(|(k, v)| ((*k).to_string(), Some((*v).to_string())))
            .collect(),
        ..ServiceFacts::default()
    }
}

/// `service` mounting the socket (and `extra` paths), with `facts`: the
/// socket's verdicts.
fn proxy_verdicts(
    a: &Allowance,
    service: &str,
    facts: ServiceFacts,
    socket: &str,
    extra: &[(HostPathKind, &str)],
) -> [String; 3] {
    let fs = fs();
    let mut paths = vec![HostPath::new(Some(service), K::VolumeBind, socket, true)];
    for (kind, p) in extra {
        paths.push(HostPath::new(Some(service), *kind, p, true));
    }
    let facts = BTreeMap::from([(service.to_string(), facts)]);
    let m = matrix(&Env::web().findings(&fs, &paths, &facts), &fs, a);
    [&m.admin, &m.bare, &m.granted].map(|v| v[0].clone())
}

/// An allowance with every field but `binds` a socket mount could be thought
/// to need, for every service of the project, and `binds` on the socket for
/// two of them: none of it admits the docker socket.
fn proxy_allowance() -> Allowance {
    let broad = AllowanceFields {
        privileged: true,
        host_network: true,
        annotations: true,
        oom: true,
        gpu: true,
        secret_mounts: true,
        ..AllowanceFields::default()
    };
    allowance(
        broad,
        vec![
            ("granted-proxy", binds(vec![rw("/var/run/docker.sock")])),
            ("agent", binds(vec![rw("/var/run/docker.sock")])),
        ],
    )
}

/// The docker socket of a socket proxy is an item at either tier: an admin
/// is admitted, a tenant only through the baseline (these verdicts are the
/// allowance's and the project's scope's). No allowance field admits it:
/// not `binds` on the socket, not every other field at once.
#[test]
fn a_socket_proxy_is_an_item_by_tier() {
    let a = proxy_allowance();
    let sock = "/var/run/docker.sock";
    // Read tier.
    let read = "socket_proxy_not_allowed";
    assert_eq!(
        proxy_verdicts(&a, "proxy", proxy(&[("CONTAINERS", "1")]), sock, &[]),
        [ADMIN, read, read]
    );
    assert_eq!(
        proxy_verdicts(&a, "proxy", proxy(&[]), "/run/docker.sock", &[]),
        [ADMIN, read, read],
        "the socket's real path"
    );
    for svc in ["proxy", "granted-proxy", "agent"] {
        assert_eq!(
            proxy_verdicts(&a, svc, proxy(&[("POST", "0")]), sock, &[]),
            [ADMIN, read, read],
            "{svc}"
        );
    }
    // An env_file is not a mount.
    assert_eq!(
        proxy_verdicts(
            &a,
            "proxy",
            proxy(&[("POST", "0")]),
            sock,
            &[(K::EnvFile, "/pool1/docker/web/app.env")]
        ),
        [ADMIN, read, read]
    );
    // Write tier.
    let post = || proxy(&[("POST", "1")]);
    let refused = "socket_proxy_write_not_allowed";
    for svc in ["proxy", "granted-proxy"] {
        assert_eq!(
            proxy_verdicts(&a, svc, post(), sock, &[]),
            [ADMIN, refused, refused],
            "{svc}"
        );
    }
    // The `-allow<METHOD>` flags, whatever the image.
    let flags = |args: &[&str]| ServiceFacts {
        image: Some("ghcr.io/wollomatic/socket-proxy".into()),
        command: Some(args.iter().map(|s| s.to_string()).collect()),
        ..ServiceFacts::default()
    };
    assert_eq!(
        proxy_verdicts(&a, "proxy", flags(&["-allowGET=.*"]), sock, &[]),
        [ADMIN, read, read]
    );
    assert_eq!(
        proxy_verdicts(&a, "proxy", flags(&["-allowPOST=.*"]), sock, &[]),
        [ADMIN, refused, refused]
    );
}

/// A socket proxy of any image is judged by the same rule: a lookalike
/// registry, another repository, a digest reference, a local build or a
/// tag the project builds. No image makes it in scope, none takes the
/// tier away, and no allowance admits any of them.
#[test]
fn a_socket_proxy_of_any_image_is_judged_alike() {
    let a = proxy_allowance();
    let sock = "/var/run/docker.sock";
    for (image, build) in [
        (Some("tecnativa/docker-socket-proxy"), false),
        (Some("wollomatic/socket-proxy:1"), false),
        (Some("evil.example/tecnativa/docker-socket-proxy"), false),
        (Some("someone/proxy@sha256:0123"), false),
        (Some("alpine:3"), false),
        (Some("web-proxy"), true),
        (None, false),
    ] {
        let facts = |env: &[(&str, &str)]| ServiceFacts {
            image: image.map(str::to_string),
            build,
            image_built: build,
            ..proxy(env)
        };
        assert_eq!(
            proxy_verdicts(&a, "proxy", facts(&[]), sock, &[]),
            [
                ADMIN,
                "socket_proxy_not_allowed",
                "socket_proxy_not_allowed"
            ],
            "{image:?}"
        );
        assert_eq!(
            proxy_verdicts(&a, "granted-proxy", facts(&[]), sock, &[]),
            [
                ADMIN,
                "socket_proxy_not_allowed",
                "socket_proxy_not_allowed"
            ],
            "{image:?}"
        );
        assert_eq!(
            proxy_verdicts(&a, "granted-proxy", facts(&[("POST", "1")]), sock, &[]),
            [
                ADMIN,
                "socket_proxy_write_not_allowed",
                "socket_proxy_write_not_allowed"
            ],
            "{image:?}"
        );
    }
}

#[test]
fn each_disqualifier_leaves_the_socket_to_the_binds() {
    let a = proxy_allowance();
    let sock = "/var/run/docker.sock";
    let base = || proxy(&[]);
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
    let disqualifiers: [(&str, Disqualify); 8] = [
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
    ];
    for (name, set) in disqualifiers {
        let mut f = base();
        set(&mut f);
        cases.push((name, f, Vec::new()));
    }
    for (name, facts, extra) in cases {
        // Not a proxy: judged like any service, and nothing admits it.
        assert_eq!(
            proxy_verdicts(&a, "proxy", facts.clone(), sock, &extra),
            tenants_refused("not_allowed"),
            "{name}"
        );
        // A service whose allowance binds the socket keeps it.
        assert_eq!(
            proxy_verdicts(&a, "agent", facts, sock, &extra),
            binds_lift("not_allowed"),
            "{name}"
        );
    }
    let fs = fs();
    // A proxy image whose only mount is not the socket is no proxy.
    let paths = [HostPath::new(Some("proxy"), K::VolumeBind, "/etc", true)];
    let facts = BTreeMap::from([("proxy".to_string(), base())]);
    let m = matrix(&Env::web().findings(&fs, &paths, &facts), &fs, &a);
    expect(&m, &[ADMIN], &["not_allowed"], &["not_allowed"]);
    // Without facts (the pre-check), no service is a proxy.
    let c = case("x", APP, K::VolumeBind, sock, true, [""; 3]);
    assert_eq!(
        one(&Env::web(), &fs, &a, &c),
        tenants_refused("not_allowed").map(String::from)
    );
}

// ---------------------------------------------------------------------------
// Nested projects
// ---------------------------------------------------------------------------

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
    let env = Env::new(
        "valheim",
        "/pool1/docker/games/valheim",
        &[],
        &["/pool1/docker"],
    );
    let rows = vec![
        case(
            "own secrets via env_file",
            APP,
            K::EnvFile,
            "/pool1/docker/games/valheim/secrets/pw.env",
            true,
            everyone("ok:secrets_delivery"),
        ),
        case(
            "own secrets via compose secrets",
            APP,
            K::SecretFile,
            "./secrets/pw",
            true,
            everyone("ok:secrets_delivery"),
        ),
        // A secrets directory is no bind source.
        case(
            "own secrets dir",
            APP,
            K::VolumeBind,
            "/pool1/docker/games/valheim/secrets",
            true,
            tenants_refused("floor:secret_dir"),
        ),
        // Another top-level directory is another project.
        case(
            "another project's directory",
            APP,
            K::VolumeBind,
            "/pool1/docker/web",
            true,
            binds_lift("floor:other_project"),
        ),
        // Its own tree is its own.
        case(
            "own tree",
            APP,
            K::VolumeBind,
            "/pool1/docker/games/valheim/config",
            false,
            everyone(LOCAL),
        ),
    ];
    run_table(&env, &fs, &granted(), &rows);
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
    fs.with_secrets.insert("/pool1/docker/ctl/boxes/one");
    let env = Env::new("ctl", "/pool1/docker/ctl", &[], &["/pool1/docker"])
        .secrets(&["/pool1/docker/ctl/boxes/one/secrets"]);
    let rows = vec![
        // The directory that contains the nested secrets, and the one above it.
        case(
            "the group directory",
            APP,
            K::VolumeBind,
            "./boxes",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "the nested project's directory",
            APP,
            K::VolumeBind,
            "./boxes/one",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        // A build context is a mount of the tree too.
        case(
            "a build context of the group",
            APP,
            K::BuildContext,
            "./boxes",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        // A sibling that holds none is still its own.
        case(
            "a sibling holding none",
            APP,
            K::VolumeBind,
            "./plain",
            false,
            everyone(LOCAL),
        ),
    ];
    run_table(&env, &fs, &granted(), &rows);
}

// ---------------------------------------------------------------------------
// Secret mounts
// ---------------------------------------------------------------------------

/// Read-write `binds` over two pools for the service `writer`, read-only for
/// the service `reader`, both with `secret_mounts`.
fn pools_allowance() -> Allowance {
    allowance(
        AllowanceFields::default(),
        vec![
            (
                "writer",
                AllowanceFields {
                    binds: vec![rw("/pool1"), rw("/pool4")],
                    secret_mounts: true,
                    ..AllowanceFields::default()
                },
            ),
            (
                "reader",
                AllowanceFields {
                    binds: vec![ro("/pool1"), ro("/pool4")],
                    secret_mounts: true,
                    ..AllowanceFields::default()
                },
            ),
        ],
    )
}

/// A read-write `secret_mounts` allowance admits a read-write mount above
/// `secrets/` directories and the project directory for the one service it
/// is held by; every check the wide trail keeps still refuses.
#[test]
fn a_read_write_secret_mounts_allowance_admits_read_write_mounts() {
    let fs = fs();
    let env = Env::new(
        "web",
        "/pool1/docker/web",
        &["/pool1/docker/web/compose.yml", "/pool1/docker/web/.env"],
        &["/pool1/docker", "/pool4/apps"],
    )
    .secrets(&[
        "/pool1/docker/db/secrets",
        "/pool1/docker/nosec/secrets",
        "/pool4/apps/vault/secrets",
    ]);
    let wr = Some("writer");
    let rd = Some("reader");
    let wide = binds_lift;
    let rows = vec![
        // The exception, read-write and read-only.
        // Read-write over this project's own compose files: nothing admits
        // that for a tenant, `secret_mounts` included.
        case(
            "pool1 rw",
            wr,
            K::VolumeBind,
            "/pool1",
            false,
            [ADMIN, "floor:project_dir", COMPOSE_FILE],
        ),
        case(
            "pool1 ro",
            wr,
            K::VolumeBind,
            "/pool1",
            true,
            wide("floor:project_dir"),
        ),
        case(
            "pool4 rw",
            wr,
            K::VolumeBind,
            "/pool4",
            false,
            wide("floor:secret_dir"),
        ),
        case(
            "docker root via driver_opts",
            wr,
            K::VolumeDriverOpts,
            "/pool1/docker",
            false,
            [ADMIN, "floor:project_dir", COMPOSE_FILE],
        ),
        // Beneath another project's directory: its data, read-write.
        case(
            "another project's data",
            wr,
            K::VolumeBind,
            "/pool1/docker/db/data",
            false,
            wide("not_allowed"),
        ),
        // A read-only entry: a read-write mount gets no exception.
        case(
            "reader pool1 ro",
            rd,
            K::VolumeBind,
            "/pool1",
            true,
            wide("floor:project_dir"),
        ),
        case(
            "reader pool1 rw",
            rd,
            K::VolumeBind,
            "/pool1",
            false,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "reader pool4 rw",
            rd,
            K::VolumeBind,
            "/pool4",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "reader pool4/media rw",
            rd,
            K::VolumeBind,
            "/pool4/media",
            false,
            tenants_refused("not_allowed"),
        ),
        // Secrets directories, at any depth.
        case(
            "another project's secrets",
            wr,
            K::VolumeBind,
            "/pool1/docker/db/secrets",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "own secrets",
            wr,
            K::VolumeBind,
            "/pool1/docker/web/secrets",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "a file in a nested secrets dir",
            wr,
            K::VolumeBind,
            "/pool4/apps/vault/secrets/x",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        // Another project's directory and files themselves: the wide trail
        // keeps the finding, which a covering entry lifts (current
        // behaviour).
        case(
            "another project's directory",
            wr,
            K::VolumeBind,
            "/pool1/docker/db",
            false,
            wide("floor:other_project"),
        ),
        case(
            "another project's compose file",
            wr,
            K::VolumeBind,
            "/pool1/docker/db/compose.yml",
            false,
            wide("floor:other_project"),
        ),
        case(
            "another project's .env",
            wr,
            K::VolumeBind,
            "/pool1/docker/db/.env",
            false,
            wide("floor:other_project"),
        ),
        // The project's own directory.
        case(
            "own directory",
            wr,
            K::VolumeBind,
            "/pool1/docker/web",
            false,
            tenants_refused("floor:project_dir"),
        ),
        // A writable mount of the project's own compose file or .env is
        // never lifted, wide trail or not.
        case(
            "own compose file rw",
            wr,
            K::VolumeBind,
            "/pool1/docker/web/compose.yml",
            false,
            tenants_refused("floor:project_file"),
        ),
        case(
            "own .env rw",
            wr,
            K::VolumeBind,
            "/pool1/docker/web/.env",
            false,
            tenants_refused("floor:project_file"),
        ),
        // Symlinks, devices, build contexts, other floors.
        case(
            "a symlink",
            wr,
            K::VolumeBind,
            "/pool1/docker/web/link/x",
            false,
            tenants_refused("symlink"),
        ),
        case(
            "a device in pool1",
            wr,
            K::Device,
            "/pool1",
            false,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "a device in pool4",
            wr,
            K::Device,
            "/pool4",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "a build context of pool4",
            wr,
            K::BuildContext,
            "/pool4",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "a build context of the docker root",
            wr,
            K::BuildContext,
            "/pool1/docker",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "docker/system",
            wr,
            K::VolumeBind,
            "/pool1/docker/system/x",
            false,
            tenants_refused("floor:docker_system"),
        ),
        case(
            "a snapshot path",
            wr,
            K::VolumeBind,
            "/pool1/x/.zfs/snapshot",
            false,
            wide("not_allowed"),
        ),
        // Another service of the project holds nothing.
        case(
            "another service pool1",
            APP,
            K::VolumeBind,
            "/pool1",
            false,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "another service pool4",
            APP,
            K::VolumeBind,
            "/pool4",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "another service pool4 ro",
            APP,
            K::VolumeBind,
            "/pool4",
            true,
            tenants_refused("floor:secret_dir"),
        ),
    ];
    run_table(&env, &fs, &pools_allowance(), &rows);
}

/// The box-manager shape: a project that is also a group, its nested
/// projects' `secrets/` directories nominal (none exists). By default a
/// directory above them is refused; `binds` with `secret_mounts` held by
/// one service admit it for that service only.
#[test]
fn a_secret_mounts_allowance_admits_a_group_of_nested_projects() {
    let mut fs = fs();
    for d in [
        "/pool1/docker/ctl",
        "/pool1/docker/ctl/boxes",
        "/pool1/docker/ctl/boxes/one",
        "/pool1/docker/ctl/boxes/two",
        "/pool1/docker/ctl/boxes/one/secrets",
        "/pool1/docker/ctl/boxes/two/secrets",
        "/pool1/docker/ctl/plain",
    ] {
        fs.dirs.insert(d);
    }
    fs.files.insert("/pool1/docker/ctl/compose.yml");
    fs.untrusted.insert("/pool1/docker/ctl/boxes/two/link");
    // Both nested projects hold a `secrets/` directory.
    fs.with_secrets.insert("/pool1/docker/ctl/boxes/one");
    fs.with_secrets.insert("/pool1/docker/ctl/boxes/two");
    let env = Env::new(
        "ctl",
        "/pool1/docker/ctl",
        &["/pool1/docker/ctl/compose.yml"],
        &["/pool1/docker"],
    )
    .secrets(&[
        "/pool1/docker/ctl/boxes/one/secrets",
        "/pool1/docker/ctl/boxes/two/secrets",
    ]);
    let held = |mode: Mode, service: &str| {
        allowance(
            AllowanceFields::default(),
            vec![(
                service,
                AllowanceFields {
                    binds: vec![bind_grant("/pool1/docker/ctl/boxes", mode)],
                    secret_mounts: true,
                    ..AllowanceFields::default()
                },
            )],
        )
    };
    let mgr = Some("manager");
    // The wide trail leaves a mount of the group nothing out of scope: the
    // verdict is the project's own.
    let rows = vec![
        case(
            "boxes rw",
            mgr,
            K::VolumeBind,
            "./boxes",
            false,
            [ADMIN, "floor:secret_dir", LOCAL],
        ),
        case(
            "boxes ro",
            mgr,
            K::VolumeBind,
            "./boxes",
            true,
            [ADMIN, "floor:secret_dir", LOCAL],
        ),
        case(
            "a nested project via driver_opts",
            mgr,
            K::VolumeDriverOpts,
            "./boxes/one",
            false,
            [ADMIN, "floor:secret_dir", LOCAL],
        ),
        // ...but not a secrets directory, a symlink, a device or a build
        // context.
        case(
            "a nested secrets dir",
            mgr,
            K::VolumeBind,
            "./boxes/one/secrets",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "a symlink",
            mgr,
            K::VolumeBind,
            "./boxes/two/link/x",
            false,
            tenants_refused("symlink"),
        ),
        case(
            "a device",
            mgr,
            K::Device,
            "/pool1/docker/ctl/boxes",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "a build context",
            mgr,
            K::BuildContext,
            "./boxes",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        // Its own directory and files: the entry does not cover them.
        case(
            "own directory",
            mgr,
            K::VolumeBind,
            ".",
            false,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "own compose file",
            mgr,
            K::VolumeBind,
            "./compose.yml",
            false,
            tenants_refused("floor:project_file"),
        ),
        // Another service of the project: the default.
        case(
            "another service",
            APP,
            K::VolumeBind,
            "./boxes",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "a sibling holding none",
            mgr,
            K::VolumeBind,
            "./plain",
            false,
            everyone(LOCAL),
        ),
    ];
    run_table(&env, &fs, &held(Mode::Rw, "manager"), &rows);

    // The default, no entry at all: the nominal secrets refuse the group.
    let none: Vec<Case> = rows
        .iter()
        .map(|c| Case {
            want: [c.want[0], c.want[1], c.want[1]],
            ..*c
        })
        .collect();
    run_table(&env, &fs, &Allowance::default(), &none);

    // A read-only entry: a read-only mount is admitted, a read-write one
    // gets no exception.
    let ro_rows = vec![
        case(
            "boxes ro",
            mgr,
            K::VolumeBind,
            "./boxes",
            true,
            [ADMIN, "floor:secret_dir", LOCAL],
        ),
        case(
            "boxes rw",
            mgr,
            K::VolumeBind,
            "./boxes",
            false,
            tenants_refused("floor:secret_dir"),
        ),
    ];
    run_table(&env, &fs, &held(Mode::Ro, "manager"), &ro_rows);

    // Held by another service: the manager gets the default.
    let elsewhere = vec![
        case(
            "boxes rw",
            mgr,
            K::VolumeBind,
            "./boxes",
            false,
            tenants_refused("floor:secret_dir"),
        ),
        case(
            "boxes ro",
            mgr,
            K::VolumeBind,
            "./boxes",
            true,
            tenants_refused("floor:secret_dir"),
        ),
    ];
    run_table(&env, &fs, &held(Mode::Rw, "other"), &elsewhere);
}

/// A top-level project `grp` that is also a group: the sub-projects `s1`,
/// `s2` and `s3` beneath it, `grp`, `s1` and `s2` each with a `secrets/`
/// directory, `s3` with none, and a `secrets` directory nested in `grp`'s
/// `data/`, which is no project.
fn group_fs() -> FakeFs {
    let mut fs = fs();
    for d in [
        "/pool1/docker/grp",
        "/pool1/docker/grp/secrets",
        "/pool1/docker/grp/data",
        "/pool1/docker/grp/data/secrets",
        "/pool1/docker/grp/s1",
        "/pool1/docker/grp/s1/secrets",
        "/pool1/docker/grp/s1/data",
        "/pool1/docker/grp/s2",
        "/pool1/docker/grp/s2/secrets",
        "/pool1/docker/grp/s3",
        "/pool1/docker/grp/s3/data",
    ] {
        fs.dirs.insert(d);
    }
    for f in [
        "/pool1/docker/grp/compose.yml",
        "/pool1/docker/grp/secrets/shared.env",
        "/pool1/docker/grp/secrets/token",
        "/pool1/docker/grp/data/secrets/x.env",
        "/pool1/docker/grp/s1/compose.yml",
        "/pool1/docker/grp/s1/secrets/own.env",
        "/pool1/docker/grp/s1/secrets/key",
        "/pool1/docker/grp/s2/compose.yml",
        "/pool1/docker/grp/s2/secrets/own.env",
        "/pool1/docker/grp/s2/secrets/key",
        "/pool1/docker/grp/s3/compose.yml",
    ] {
        fs.files.insert(f);
    }
    for d in [
        "/pool1/docker/grp",
        "/pool1/docker/grp/s1",
        "/pool1/docker/grp/s2",
    ] {
        fs.with_secrets.insert(d);
    }
    fs
}

/// The project `name` of [`group_fs`]'s group, at `dir`: its ancestor
/// projects (`grp` for a sub-project, none for `grp`), and every other
/// project's `secrets/` as the helper knows them (the group's, `s3`'s that
/// does not exist, the other top-level projects').
fn group_env(name: &str, dir: &str) -> Env {
    let secrets = [
        "/pool1/docker/grp/secrets",
        "/pool1/docker/grp/s1/secrets",
        "/pool1/docker/grp/s2/secrets",
        "/pool1/docker/grp/s3/secrets",
        "/pool1/docker/web/secrets",
        "/pool1/docker/db/secrets",
    ];
    let compose = format!("{dir}/compose.yml");
    let ancestors: &[&str] = if dir == "/pool1/docker/grp" {
        &[]
    } else {
        &["/pool1/docker/grp"]
    };
    let own = format!("{dir}/secrets");
    let other_secrets: Vec<&str> = secrets.into_iter().filter(|s| *s != own).collect();
    Env::new(name, dir, &[compose.as_str()], &["/pool1/docker"])
        .ancestors(ancestors)
        .secrets(&other_secrets)
}

/// A sub-project may deliver (`env_file`, `secrets:`, `configs:`) from its
/// own `secrets/` and from its ancestor project's (the parent's). A
/// sibling's `secrets/`, another top-level project's, and a `secrets`
/// directory nested in a directory that is no project are
/// `floor:foreign_secret`; interpolation stays the project's own `secrets/`
/// only (`secrets_interpolation`).
#[test]
fn a_sub_project_delivers_from_its_own_and_its_ancestors_secrets() {
    let fs = group_fs();
    let none = Allowance::default();
    let delivered = everyone("ok:secrets_delivery");
    let foreign = tenants_refused("floor:foreign_secret");
    for (name, dir, sibling) in [
        ("s1", "/pool1/docker/grp/s1", "../s2/secrets/key"),
        ("s2", "/pool1/docker/grp/s2", "../s1/secrets/key"),
    ] {
        let env = group_env(name, dir);
        let cases = [
            // The parent's `secrets/`, shared by both siblings.
            case(
                "the parent's secrets via env_file",
                APP,
                K::EnvFile,
                "../secrets/shared.env",
                true,
                delivered,
            ),
            case(
                "the parent's secrets via compose secrets",
                None,
                K::SecretFile,
                "/pool1/docker/grp/secrets/token",
                true,
                delivered,
            ),
            case(
                "the parent's secrets via configs",
                None,
                K::ConfigFile,
                "../secrets/token",
                true,
                delivered,
            ),
            optional(case(
                "a missing optional env_file in the parent's secrets",
                APP,
                K::EnvFile,
                "../secrets/absent.env",
                true,
                delivered,
            )),
            // Its own `secrets/`, beside the parent's.
            case(
                "own secrets via env_file",
                APP,
                K::EnvFile,
                "./secrets/own.env",
                true,
                delivered,
            ),
            case(
                "own secrets via compose secrets",
                None,
                K::SecretFile,
                "./secrets/key",
                true,
                delivered,
            ),
            // A sibling's `secrets/` is the sibling's.
            case(
                "a sibling's secrets via compose secrets",
                None,
                K::SecretFile,
                sibling,
                true,
                foreign,
            ),
            case(
                "a sibling's secrets via env_file",
                APP,
                K::EnvFile,
                if name == "s1" {
                    "../s2/secrets/own.env"
                } else {
                    "../s1/secrets/own.env"
                },
                true,
                foreign,
            ),
            // Outside the group, or in no project of it.
            case(
                "another top-level project's secrets",
                None,
                K::SecretFile,
                "/pool1/docker/db/secrets/password",
                true,
                foreign,
            ),
            case(
                "a secrets/ nested in a directory that is no project",
                APP,
                K::EnvFile,
                "../data/secrets/x.env",
                true,
                foreign,
            ),
            // Compose interpolates from the project's own `secrets/` only.
            case(
                "the parent's secrets via include env_file",
                None,
                K::IncludeEnvFile,
                "../secrets/shared.env",
                true,
                everyone("secrets_interpolation"),
            ),
            case(
                "the parent's secrets as the dotenv",
                None,
                K::Dotenv,
                "../secrets/shared.env",
                true,
                everyone("secrets_interpolation"),
            ),
            case(
                "own secrets via include env_file",
                None,
                K::IncludeEnvFile,
                "./secrets/own.env",
                true,
                everyone("ok:secrets_source"),
            ),
        ];
        run_table(&env, &fs, &none, &cases);
    }
}

/// The parent may deliver from its own `secrets/` only: a sub-project's
/// `secrets/` (a descendant's) is `floor:foreign_secret`, as is a `secrets`
/// directory nested in its own `data/`.
#[test]
fn a_parent_project_does_not_deliver_from_a_sub_projects_secrets() {
    let fs = group_fs();
    let none = Allowance::default();
    let foreign = tenants_refused("floor:foreign_secret");
    run_table(
        &group_env("grp", "/pool1/docker/grp"),
        &fs,
        &none,
        &[
            case(
                "own secrets via env_file",
                APP,
                K::EnvFile,
                "./secrets/shared.env",
                true,
                everyone("ok:secrets_delivery"),
            ),
            case(
                "a sub-project's secrets via env_file",
                APP,
                K::EnvFile,
                "./s1/secrets/own.env",
                true,
                foreign,
            ),
            case(
                "a sub-project's secrets via configs",
                None,
                K::ConfigFile,
                "/pool1/docker/grp/s2/secrets/key",
                true,
                foreign,
            ),
            case(
                "a sub-project's secrets via include env_file",
                None,
                K::IncludeEnvFile,
                "./s1/secrets/own.env",
                true,
                everyone("secrets_interpolation"),
            ),
            case(
                "own secrets nested in data",
                APP,
                K::EnvFile,
                "./data/secrets/x.env",
                true,
                foreign,
            ),
        ],
    );
}

/// A bind is judged per mount, by whether its source holds a `secrets/`
/// directory that exists: binding a whole sub-project that has one is
/// `floor:secret_dir`, from its parent or its sibling; binding one that has
/// none is not.
#[test]
fn a_bind_of_a_sub_project_is_refused_only_when_it_holds_a_secrets_directory() {
    let fs = group_fs();
    let none = Allowance::default();
    // The parent: its sub-projects are beneath its own directory.
    run_table(
        &group_env("grp", "/pool1/docker/grp"),
        &fs,
        &none,
        &[
            case(
                "a sub-project holding secrets",
                APP,
                K::VolumeBind,
                "./s1",
                true,
                tenants_refused("floor:secret_dir"),
            ),
            case(
                "a sub-project with no secrets",
                APP,
                K::VolumeBind,
                "./s3",
                true,
                everyone(LOCAL),
            ),
            case(
                "a sub-project's data",
                APP,
                K::VolumeBind,
                "./s1/data",
                false,
                everyone(LOCAL),
            ),
        ],
    );
    // A sibling: outside its own directory, so out of its scope as well.
    let env = group_env("s2", "/pool1/docker/grp/s2");
    let bind = |path: &'static str| case("a sibling", APP, K::VolumeBind, path, true, [""; 3]);
    let rules = |c: &Case| -> Vec<String> {
        check_with(&env.scope(), &[host_path(c)], &BTreeMap::new(), &fs)
            .iter()
            .flat_map(|j| {
                j.trail()
                    .iter()
                    .filter_map(|c| c.rule().map(ToString::to_string))
            })
            .collect()
    };
    let holding = bind("../s1");
    assert!(
        rules(&holding).contains(&"floor:secret_dir".to_string()),
        "{:?}",
        rules(&holding)
    );
    assert_eq!(
        one(&env, &fs, &none, &holding),
        [ADMIN, "floor:secret_dir", "floor:secret_dir"]
    );
    let empty = bind("../s3");
    assert!(
        !rules(&empty).iter().any(|r| r.contains("secret")),
        "{:?}",
        rules(&empty)
    );
    assert_eq!(
        one(&env, &fs, &none, &empty),
        [ADMIN, "not_allowed", "not_allowed"]
    );
}

/// `secret_mounts` widens only the mounts its own entry's `binds` admit:
/// on a service's entry it does not widen what `all.binds` admits for that
/// service, and on the entry that also grants the bind it does.
#[test]
fn secret_mounts_widens_only_the_binds_of_its_own_entry() {
    let split = allowance(
        binds(vec![rw("/pool1")]),
        vec![(
            "kopia",
            AllowanceFields {
                secret_mounts: true,
                ..AllowanceFields::default()
            },
        )],
    );
    let rows = vec![
        case(
            "kopia binds /pool1 ro, split",
            KOPIA,
            K::VolumeBind,
            "/pool1",
            true,
            tenants_refused("floor:project_dir"),
        ),
        case(
            "app binds /pool1 rw, split",
            APP,
            K::VolumeBind,
            "/pool1",
            false,
            tenants_refused("floor:project_dir"),
        ),
    ];
    run_table(&Env::web(), &fs(), &split, &rows);

    let own = allowance(
        AllowanceFields::default(),
        vec![(
            "kopia",
            AllowanceFields {
                binds: vec![rw("/pool1")],
                secret_mounts: true,
                ..AllowanceFields::default()
            },
        )],
    );
    let rows = vec![
        case(
            "kopia binds /pool1 ro",
            KOPIA,
            K::VolumeBind,
            "/pool1",
            true,
            binds_lift("floor:project_dir"),
        ),
        // Read-write, it covers the project's own compose files.
        case(
            "kopia binds /pool1 rw",
            KOPIA,
            K::VolumeBind,
            "/pool1",
            false,
            [ADMIN, "floor:project_dir", COMPOSE_FILE],
        ),
        case(
            "app binds /pool1 rw",
            APP,
            K::VolumeBind,
            "/pool1",
            false,
            tenants_refused("floor:project_dir"),
        ),
        // Nothing covers /pool4.
        case(
            "kopia binds /pool4 rw",
            KOPIA,
            K::VolumeBind,
            "/pool4",
            false,
            tenants_refused("floor:secret_dir"),
        ),
    ];
    run_table(&Env::web(), &fs(), &own, &rows);
}

// ---------------------------------------------------------------------------
// Rule 8
// ---------------------------------------------------------------------------

/// A writable mount may not contain another mount's source: docker mounts
/// that source by path again at every start, so a container writing above
/// it could replace it first. Equal sources, read-only outer mounts and
/// siblings are not refused. An admin is admitted the refusal.
#[test]
fn a_writable_mount_may_not_contain_another_mounts_source() {
    let fs = fs();
    let env = Env::web();
    let run = |paths: &[(Option<&str>, HostPathKind, &str, bool)]| {
        let hps: Vec<HostPath> = paths
            .iter()
            .map(|(s, k, p, ro)| HostPath::new(*s, *k, p, *ro))
            .collect();
        matrix(&env.findings(&fs, &hps, &BTreeMap::new()), &fs, &granted())
    };
    let wcm = "writable_contains_mount";
    // Across services, and within one.
    let m = run(&[
        (APP, K::VolumeBind, "./data", false),
        (Some("db"), K::VolumeBind, "./data/sub", true),
    ]);
    expect(&m, &[ADMIN, LOCAL], &[wcm, LOCAL], &[wcm, LOCAL]);
    let m = run(&[
        (APP, K::VolumeBind, "./data", false),
        (APP, K::VolumeBind, "./data/sub", false),
    ]);
    expect(&m, &[ADMIN, LOCAL], &[wcm, LOCAL], &[wcm, LOCAL]);
    // A secret or config file is a bind mount too; so is a bound volume.
    let m = run(&[
        (APP, K::VolumeBind, "./data", false),
        (None, K::ConfigFile, "./data/app.conf", true),
    ]);
    expect(&m, &[ADMIN, LOCAL], &[wcm, LOCAL], &[wcm, LOCAL]);
    let m = run(&[
        (APP, K::VolumeDriverOpts, "./data", false),
        (APP, K::VolumeExisting, "./data/x", true),
    ]);
    expect(&m, &[ADMIN, LOCAL], &[wcm, LOCAL], &[wcm, LOCAL]);
    // Beneath a binds tree as well: the entry covers the path, never the
    // rule 8 finding.
    let m = run(&[
        (APP, K::VolumeBind, "/pool1/media", false),
        (Some("db"), K::VolumeBind, "/pool1/media/films", true),
    ]);
    expect(
        &m,
        &[ADMIN, ADMIN],
        &["not_allowed", "not_allowed"],
        &[wcm, BINDS],
    );
    // Not refused: the same source twice, a read-only outer mount, siblings.
    for paths in [
        [
            (APP, K::VolumeBind, "./data", false),
            (Some("db"), K::VolumeBind, "./data", false),
        ],
        [
            (APP, K::VolumeBind, "./data", true),
            (Some("db"), K::VolumeBind, "./data/sub", false),
        ],
        [
            (APP, K::VolumeBind, "./data", false),
            (Some("db"), K::VolumeBind, "./certs", false),
        ],
    ] {
        let m = run(&paths);
        expect(&m, &[LOCAL, LOCAL], &[LOCAL, LOCAL], &[LOCAL, LOCAL]);
    }
}

/// A writable mount may cover no file compose reads: compose reads it for
/// the render the check judges and again for the verb. A read-only mount
/// may, and one beside the file is not refused.
#[test]
fn a_writable_mount_may_not_cover_a_file_compose_reads() {
    let fs = fs();
    let env = Env::new(
        "web",
        "/pool1/docker/web",
        &["/pool1/docker/web/compose.yml"],
        &["/pool1/docker"],
    )
    .read(&["/pool1/docker/web/inc/base.yml"]);
    let run = |paths: &[(Option<&str>, HostPathKind, &str, bool)]| {
        let hps: Vec<HostPath> = paths
            .iter()
            .map(|(s, k, p, ro)| HostPath::new(*s, *k, p, *ro))
            .collect();
        matrix(&env.findings(&fs, &hps, &BTreeMap::new()), &fs, &granted())
    };
    let wcc = "writable_contains_compose_file";
    // An included file the pre-check read.
    for path in ["./inc", "./inc/base.yml"] {
        let m = run(&[(APP, K::VolumeBind, path, false)]);
        expect(&m, &[ADMIN], &[wcc], &[wcc]);
    }
    let m = run(&[(APP, K::VolumeBind, "./inc", true)]);
    expect(&m, &[LOCAL], &[LOCAL], &[LOCAL]);
    let m = run(&[(APP, K::VolumeBind, "./inc/other", false)]);
    expect(&m, &[LOCAL], &[LOCAL], &[LOCAL]);
    // An env_file or label_file of the rendered config, in any service.
    for kind in [K::EnvFile, K::LabelFile] {
        let m = run(&[
            (APP, K::VolumeBind, "./data", false),
            (Some("db"), kind, "./data/app.env", true),
        ]);
        expect(&m, &[ADMIN, LOCAL], &[wcc, LOCAL], &[wcc, LOCAL]);
    }
    let m = run(&[
        (APP, K::VolumeBind, "./data", true),
        (APP, K::EnvFile, "./data/app.env", true),
    ]);
    expect(&m, &[LOCAL, LOCAL], &[LOCAL, LOCAL], &[LOCAL, LOCAL]);
}

/// The pre-check's compose-read files are the real paths of its compose
/// files, `.env`, includes, extends, env files and label files.
#[test]
fn compose_read_lists_every_file_compose_reads() {
    let fs = fs();
    let env = Env::new("web", "/pool1/docker/web", &[], &["/pool1/docker"]);
    let paths = [
        HostPath::new(None, K::Include, "./inc/a.yml", true),
        HostPath::new(APP, K::Extends, "./ext/b.yml", true),
        HostPath::new(APP, K::EnvFile, "./app.env", true),
        HostPath::new(APP, K::VolumeBind, "./data", false),
    ];
    let got: Vec<String> = compose_read(&env.scope(), &paths, &fs)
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

/// An `include` or `extends` naming a remote resource is `Strict`: refused
/// for a tenant whatever it holds, admitted for an admin, and reported as
/// written: compose would fetch it, and nothing it names is pre-checked.
#[test]
fn a_remote_include_or_extends_is_refused_for_a_tenant() {
    let fs = fs();
    let env = Env::new("web", "/pool1/docker/web", &[], &[]);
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
        let f = env.findings(&fs, &[hp], &BTreeMap::new());
        for (caller, want) in [
            (admin(), ADMIN),
            (tenant(Allowance::default()), "remote_include"),
            (tenant(granted()), "remote_include"),
        ] {
            let d = decided(&f, &caller, &fs);
            assert_eq!(render(&d), [want], "{path}");
            assert_eq!(d.reports[0].path, path);
        }
    }
    // A local include is judged as before, an `@` or `:` past its first
    // component included.
    for path in ["./inc/a.yml", "inc/a@b:c.yml"] {
        let c = case(
            "local include",
            None,
            K::Include,
            path,
            true,
            everyone(LOCAL),
        );
        assert_eq!(one(&env, &fs, &granted(), &c), c.want, "{path}");
    }
}

/// The judge records every finding a path crosses: an `env_file` reached
/// through a symlink into another project's `.env` is `OutOfScope`
/// (`floor:other_project`) and then `Strict` (`symlink`), so admitting the
/// first cannot hide the second.
#[test]
fn a_strict_finding_is_not_hidden_behind_an_out_of_scope_one() {
    let mut fs = fs();
    fs.trusted
        .insert("/pool1/docker/web/db.env", "/pool1/docker/db/.env");
    let env = Env::web();
    let hp = HostPath::new(Some("app"), K::EnvFile, "./db.env", true);
    let findings = env.findings(&fs, std::slice::from_ref(&hp), &BTreeMap::new());
    let judged = findings.rest().next().unwrap();
    let rules: Vec<String> = judged
        .trail()
        .iter()
        .map(|c| c.rule().map_or_else(|| "in_scope".into(), BindRule::id))
        .collect();
    assert_eq!(rules, ["floor:other_project", "symlink"]);
    assert!(matches!(judged.class(), Class::OutOfScope { .. }));
    assert!(matches!(judged.trail()[1], Class::Strict(_)));
    // The admin is admitted both; a tenant whose binds lift the first is
    // still refused the second.
    let m = matrix(&findings, &fs, &granted());
    expect(&m, &[ADMIN], &["floor:other_project"], &["symlink"]);
}

/// The baseline admits nothing that reaches another project's `secrets/`
/// (`floor:secret_dir`, `floor:foreign_secret`, `floor:scan_limit`) nor a
/// writable mount above another mount's source (`writable_contains_mount`),
/// even when it holds every item of the check: an admin's backup mount of
/// the projects root survives an image swap in the baseline, and must not
/// hand every project's secrets to the tenant's own code. `secret_mounts`
/// with `binds` still admits the whole pool, through the wide trail.
#[test]
fn the_baseline_admits_no_secret_reaching_or_mount_covering_path() {
    let fs = fs();
    let env = Env::web().secrets(&["/pool1/docker/db/secrets", "/pool4/apps/vault/secrets"]);
    let paths = [
        HostPath::new(KOPIA, K::VolumeBind, "/pool1/docker", true),
        HostPath::new(APP, K::VolumeBind, "/pool4", true),
        HostPath::new(APP, K::VolumeBind, "/pool3", true),
        HostPath::new(APP, K::EnvFile, "../db/secrets/creds.env", true),
        HostPath::new(APP, K::VolumeBind, "./data", false),
        HostPath::new(Some("db"), K::VolumeBind, "./data/sub", true),
    ];
    let f = env.findings(&fs, &paths, &BTreeMap::new());
    // A baseline holding every out-of-scope item every entry names.
    let mut services: BTreeMap<String, BTreeSet<crate::baseline::item::Item>> = BTreeMap::new();
    for j in f.ordered() {
        for c in std::iter::once(j.trail()).chain(j.wide()).flatten() {
            if let Class::OutOfScope { item, .. } = c {
                services
                    .entry(j.service.clone().unwrap())
                    .or_default()
                    .insert(item.clone());
            }
        }
    }
    let baseline = Baseline::of(BTreeSet::new(), services);
    let with = |a: Allowance| render(&decide(&f, &tenant(a), &baseline, &fs));
    assert_eq!(
        with(Allowance::default()),
        [
            "floor:secret_dir",
            "floor:secret_dir",
            "floor:scan_limit",
            "floor:foreign_secret",
            "writable_contains_mount",
            LOCAL,
        ]
    );
    // `secret_mounts` admits kopia's pool mount: its wide trail carries no
    // secret check, so what is left on it (the bind itself) the baseline
    // holds. The rest stands.
    assert_eq!(
        with(kopia_allowance()),
        [
            "ok:baseline",
            "floor:secret_dir",
            "floor:scan_limit",
            "floor:foreign_secret",
            "writable_contains_mount",
            LOCAL,
        ]
    );
    // An admin is admitted all of it.
    assert_eq!(
        render(&decide(&f, &admin(), &baseline, &fs)),
        [ADMIN, ADMIN, ADMIN, ADMIN, ADMIN, LOCAL]
    );
}

/// A file compose interpolates from is admitted only directly in the
/// project's own `secrets/`: the scrub scan reads every entry there or
/// fails, while one nested deeper it skips when it cannot read it, so its
/// values could reach the render unscrubbed. Refused for every caller.
/// Delivery into a container from a nested file is unchanged.
#[test]
fn interpolation_from_a_nested_secrets_file_is_refused_for_every_caller() {
    let mut fs = fs();
    fs.dirs.insert("/pool1/docker/web/secrets/sub");
    fs.files.insert("/pool1/docker/web/secrets/sub/x.env");
    let env = Env::web();
    let cases = [
        case(
            "a dotenv directly in secrets",
            None,
            K::Dotenv,
            "./secrets/.env",
            true,
            everyone("ok:secrets_source"),
        ),
        case(
            "an include env_file nested in secrets",
            None,
            K::IncludeEnvFile,
            "./secrets/sub/x.env",
            true,
            everyone("secrets_interpolation"),
        ),
        case(
            "a dotenv nested in secrets",
            None,
            K::Dotenv,
            "./secrets/sub/x.env",
            true,
            everyone("secrets_interpolation"),
        ),
        case(
            "an env_file nested in secrets is still delivered",
            APP,
            K::EnvFile,
            "./secrets/sub/x.env",
            true,
            everyone("ok:secrets_delivery"),
        ),
    ];
    run_table(&env, &fs, &granted(), &cases);
}

// ---------------------------------------------------------------------------
// Variables in the paths compose reads
// ---------------------------------------------------------------------------

/// A raw path as the pre-check reads it, its variables resolved from a
/// project `.env` holding `dotenv` (`None`: no `.env`).
fn interpolated(kind: HostPathKind, written: &str, dotenv: Option<&str>) -> HostPath {
    let mut hp = HostPath::new(Some("app"), kind, written, true);
    if matches!(kind, K::Include | K::IncludeEnvFile) {
        hp.service = None;
    }
    hp.raw = true;
    let env = crate::compose::interp::Env::project(Ok(dotenv.map(str::to_string)));
    crate::compose::interp::resolve(&mut hp, &env);
    hp
}

/// The verdicts `[admin, bare, granted]` of one path, and its report.
fn verdicts(env: &Env, fs: &FakeFs, hp: HostPath) -> (Vec<String>, HostPathReport) {
    let f = env.findings(fs, &[hp], &BTreeMap::new());
    let m = matrix(&f, fs, &granted());
    let report = decided(&f, &tenant(Allowance::default()), fs).reports[0].clone();
    (
        [m.admin, m.bare, m.granted].into_iter().flatten().collect(),
        report,
    )
}

/// A path written with `${PROJECT_BASE_PATH}` (or another supported form) is
/// judged exactly as the resolved path written literally: the same verdict
/// for every caller, the same reported path, and the path as written beside
/// it. Interpolation never widens what is admitted.
#[test]
fn a_resolved_path_is_judged_as_if_written_literally() {
    let fs = fs();
    let env = Env::web();
    let web = "PROJECT_BASE_PATH=/pool1/docker/web\n";
    let db = "PROJECT_BASE_PATH=/pool1/docker/db\n";
    let etc = "PROJECT_BASE_PATH=/etc\n";
    for (kind, written, dotenv, literal, want) in [
        // The project's own `secrets/`, by the existing delivery rules.
        (
            K::EnvFile,
            "${PROJECT_BASE_PATH}/secrets/db.env",
            web,
            "/pool1/docker/web/secrets/db.env",
            everyone("ok:secrets_delivery"),
        ),
        // The project's own `.env`, as `./.env` is.
        (
            K::EnvFile,
            "${PROJECT_BASE_PATH}/.env",
            web,
            "./.env",
            everyone(LOCAL),
        ),
        // Another project's `.env` and secrets, `/etc`: out of scope.
        (
            K::EnvFile,
            "${PROJECT_BASE_PATH}/.env",
            db,
            "/pool1/docker/db/.env",
            binds_lift("floor:other_project"),
        ),
        (
            K::EnvFile,
            "${PROJECT_BASE_PATH}/secrets/creds.env",
            db,
            "/pool1/docker/db/secrets/creds.env",
            tenants_refused("floor:foreign_secret"),
        ),
        (
            K::EnvFile,
            "${PROJECT_BASE_PATH}/x.env",
            etc,
            "/etc/x.env",
            [ADMIN, "not_allowed", "not_allowed"],
        ),
        // An include inside the project, and one outside it.
        (
            K::Include,
            "${PROJECT_BASE_PATH}/child/compose.yaml",
            web,
            "/pool1/docker/web/child/compose.yaml",
            everyone(LOCAL),
        ),
        (
            K::Include,
            "${PROJECT_BASE_PATH}/compose.yml",
            db,
            "/pool1/docker/db/compose.yml",
            [ADMIN, "floor:other_project", "floor:other_project"],
        ),
        // The other supported forms.
        (
            K::Extends,
            "$PROJECT_BASE_PATH/ext/base.yml",
            web,
            "/pool1/docker/web/ext/base.yml",
            everyone(LOCAL),
        ),
        (
            K::EnvFile,
            "${UNSET:-/pool1/docker/web}/app.env",
            web,
            "/pool1/docker/web/app.env",
            everyone(LOCAL),
        ),
        (
            K::EnvFile,
            "${UNSET-/pool1/docker/web}/app.env",
            web,
            "/pool1/docker/web/app.env",
            everyone(LOCAL),
        ),
        (
            K::LabelFile,
            "${PROJECT_BASE_PATH:-/etc}/app.labels",
            web,
            "/pool1/docker/web/app.labels",
            everyone(LOCAL),
        ),
        // `$$` is a literal `$` in the resolved path.
        (
            K::EnvFile,
            "${PROJECT_BASE_PATH}/$$x.env",
            web,
            "/pool1/docker/web/$x.env",
            everyone(LOCAL),
        ),
        // An include's env file in the project's own `secrets/`.
        (
            K::IncludeEnvFile,
            "${PROJECT_BASE_PATH}/secrets/.env",
            web,
            "/pool1/docker/web/secrets/.env",
            everyone("ok:secrets_source"),
        ),
    ] {
        let hp = interpolated(kind, written, Some(dotenv));
        assert_eq!(hp.written(), Some(written), "{written}");
        let mut lit = HostPath::new(hp.service.as_deref(), kind, literal, true);
        lit.raw = false;
        let (got, report) = verdicts(&env, &fs, hp);
        let (want_lit, lit_report) = verdicts(&env, &fs, lit);
        assert_eq!(got, want_lit, "{written} vs {literal}");
        assert_eq!(got, strings(&want), "{written}");
        assert_eq!(report.path, lit_report.path, "{written}");
        assert_eq!(report.written.as_deref(), Some(written));
        assert_eq!(report.detail, None);
    }
}

/// A refusal of a resolved path names the path as written and as resolved,
/// keeping its rule id.
#[test]
fn a_refused_resolved_path_names_both_forms() {
    let fs = fs();
    let env = Env::web();
    let hp = interpolated(
        K::EnvFile,
        "${PROJECT_BASE_PATH}/.env",
        Some("PROJECT_BASE_PATH=/pool1/docker/db\n"),
    );
    let f = env.findings(&fs, &[hp], &BTreeMap::new());
    let d = decided(&f, &tenant(Allowance::default()), &fs);
    let e = denied(d.refusals);
    assert!(
        e.message.contains(
            "service app: env_file ${PROJECT_BASE_PATH}/.env -> /pool1/docker/db/.env \
             (floor:other_project; lift: allowance:binds)"
        ),
        "{}",
        e.message
    );
    assert_eq!(e.data["violations"][0]["rule"], "floor:other_project");
    assert_eq!(e.data["violations"][0]["path"], "/pool1/docker/db/.env");
    assert_eq!(
        e.data["violations"][0]["written"],
        "${PROJECT_BASE_PATH}/.env"
    );
    // The admin is admitted it (out of scope), and asked per its triggers.
    assert!(!decided(&f, &admin(), &fs).refused());
}

/// A variable no env file sets, a form the helper does not reproduce, and a
/// variable compose takes from its own environment stay `interpolated`
/// (`Strict`: refused to a tenant, admitted to an admin), reported as
/// written with why.
#[test]
fn an_unresolved_variable_stays_interpolated_naming_why() {
    let fs = fs();
    let env = Env::web();
    for (written, dotenv, why) in [
        (
            "${PROJECT_BASE_PATH}/x.env",
            None,
            "PROJECT_BASE_PATH unset",
        ),
        (
            "${PROJECT_BASE_PATH}/x.env",
            Some("OTHER=/pool1/docker/web\n"),
            "PROJECT_BASE_PATH unset",
        ),
        (
            "${PROJECT_BASE_PATH:?set it}/x.env",
            Some("PROJECT_BASE_PATH=/pool1/docker/web\n"),
            "${PROJECT_BASE_PATH:?set it} is not resolved",
        ),
        (
            "${UNSET:-${PROJECT_BASE_PATH}}/x.env",
            Some("PROJECT_BASE_PATH=/pool1/docker/web\n"),
            "${UNSET:-${PROJECT_BASE_PATH} is not resolved",
        ),
        (
            "${HOME}/x.env",
            Some("HOME=/pool1/docker/web\n"),
            "HOME is compose's own environment, not the project's",
        ),
        (
            "${PROJECT_BASE_PATH}/x.env",
            Some("PROJECT_BASE_PATH=\"${OTHER}\"\n"),
            "PROJECT_BASE_PATH unknown: ",
        ),
    ] {
        let hp = interpolated(K::EnvFile, written, dotenv);
        assert!(hp.uninterpolated(), "{written}");
        let (got, report) = verdicts(&env, &fs, hp.clone());
        assert_eq!(got, strings(&tenants_refused("interpolated")), "{written}");
        assert_eq!(report.path, written);
        assert_eq!(report.written, None);
        assert!(
            report.detail.as_deref().is_some_and(|d| d.starts_with(why)),
            "{written}: {:?}",
            report.detail
        );
        let f = env.findings(&fs, &[hp], &BTreeMap::new());
        let e = denied(decided(&f, &tenant(Allowance::default()), &fs).refusals);
        assert!(
            e.message
                .contains(&format!("env_file {written} (interpolated: {why}")),
            "{}",
            e.message
        );
        assert_eq!(e.data["violations"][0]["rule"], "interpolated");
    }
}

/// The pre-check end to end: `include: ${PROJECT_BASE_PATH}/child/...` and
/// the included file's `${PROJECT_BASE_PATH}/child/x.env` resolve to the
/// including project's directory (its `.env` wins over the child's), and
/// both are the project's own for every caller.
#[test]
fn an_included_file_s_paths_resolve_to_the_including_project() {
    let fs = fs();
    let env = Env::web();
    let files: BTreeMap<&str, &str> = [
        (
            "/pool1/docker/web/.env",
            "PROJECT_BASE_PATH=/pool1/docker/web\n",
        ),
        (
            "/pool1/docker/web/compose.yml",
            "include:\n  - ${PROJECT_BASE_PATH}/child/compose.yaml\n",
        ),
        (
            "/pool1/docker/web/child/.env",
            "PROJECT_BASE_PATH=/pool1/docker/db\n",
        ),
        (
            "/pool1/docker/web/child/compose.yaml",
            "services:\n  app:\n    env_file: ${PROJECT_BASE_PATH}/child/x.env\n",
        ),
    ]
    .into();
    let (paths, err) = crate::compose::collect_refs(
        &np("/pool1/docker/web"),
        vec![(np("/pool1/docker/web/compose.yml"), None)],
        &mut |abs| {
            Ok(files
                .get(abs.to_string().as_str())
                .map(|t| t.as_bytes().to_vec()))
        },
    );
    assert_eq!(err, None);
    let f = env.findings(&fs, &paths, &BTreeMap::new());
    let m = matrix(&f, &fs, &granted());
    expect(&m, &[LOCAL, LOCAL], &[LOCAL, LOCAL], &[LOCAL, LOCAL]);
    let d = decided(&f, &tenant(Allowance::default()), &fs);
    let shown: Vec<(&str, Option<&str>)> = d
        .reports
        .iter()
        .map(|r| (r.path.as_str(), r.written.as_deref()))
        .collect();
    assert_eq!(
        shown,
        [
            (
                "/pool1/docker/web/child/compose.yaml",
                Some("${PROJECT_BASE_PATH}/child/compose.yaml")
            ),
            (
                "/pool1/docker/web/child/x.env",
                Some("${PROJECT_BASE_PATH}/child/x.env")
            ),
        ]
    );
}

// ---------------------------------------------------------------------------
// Trusted mode
// ---------------------------------------------------------------------------

/// A tenant of a trusted project: `allowance` with the owner's `trusted`
/// flag set.
fn trusted(allowance: Allowance) -> Caller {
    tenant(Allowance {
        trusted: true,
        ..allowance
    })
}

/// The project `web` at `/pool1/docker/nosec`: no `secrets/` of its own,
/// and a nested sub-project `sub` with none either.
fn nosec() -> (Env, FakeFs) {
    let mut fs = fs();
    fs.dirs.insert("/pool1/docker/nosec/sub");
    fs.dirs.insert("/pool1/docker/nosec/data/x");
    fs.dirs.insert("/pool1/docker/nosec/src");
    fs.files.insert("/pool1/docker/nosec/compose.yml");
    let env = Env::new(
        "web",
        "/pool1/docker/nosec",
        &[
            "/pool1/docker/nosec/compose.yml",
            "/pool1/docker/nosec/.env",
        ],
        &["/pool1/docker", "/pool3/apps", "/pool4/apps"],
    )
    .secrets(&[
        "/pool1/docker/web/secrets",
        "/pool1/docker/db/secrets",
        "/pool1/docker/nosec/sub/secrets",
        "/pool4/apps/vault/secrets",
    ]);
    (env, fs)
}

/// [`nosec`], its sub-project `sub` holding a `secrets/`.
fn nosec_with_sub_secrets() -> (Env, FakeFs) {
    let (env, mut fs) = nosec();
    fs.dirs.insert("/pool1/docker/nosec/sub/secrets");
    fs.with_secrets.insert("/pool1/docker/nosec/sub");
    (env, fs)
}

/// `(verdict, lift)` of each report of `paths` judged in one check and
/// decided for `caller`: `ok:<rule>` (no lift), or the refused rule and its
/// lift.
fn verdict_and_lift(
    env: &Env,
    fs: &FakeFs,
    paths: &[HostPath],
    caller: &Caller,
) -> Vec<(String, Option<String>)> {
    let f = env.findings(fs, paths, &BTreeMap::new());
    let d = decided(&f, caller, fs);
    d.reports
        .iter()
        .map(|r| {
            if r.allowed {
                (format!("ok:{}", r.rule), None)
            } else {
                let lift = d
                    .refusals
                    .iter()
                    .find(|v| v.path == r.path && v.service == r.service && v.kind == r.kind)
                    .and_then(|v| v.lift.clone());
                (r.rule.clone(), lift)
            }
        })
        .collect()
}

/// The trusted mode admits a read-only mount of the project directory
/// itself when it holds no `secrets/` (`ok:trusted`), where a bare tenant
/// is refused `floor:project_dir`; every other path of the tree a bare
/// tenant is already admitted (`project_local`), writable binds, build
/// contexts and a nested sub-project directory included. Off by default,
/// and an admin is unaffected.
#[test]
fn trusted_mode_admits_the_projects_own_tree() {
    let (env, fs) = nosec();
    let bare = tenant(Allowance::default());
    let on = trusted(Allowance::default());
    let one = |hp: HostPath| {
        (
            verdict_and_lift(&env, &fs, std::slice::from_ref(&hp), &bare),
            verdict_and_lift(&env, &fs, &[hp], &on),
        )
    };
    let ok = |r: &str| vec![(r.to_string(), None)];
    let dir = HostPath::new(APP, K::VolumeBind, ".", true);
    let (b, t) = one(dir.clone());
    assert_eq!(
        b,
        [(
            "floor:project_dir".to_string(),
            Some("baseline".to_string())
        )]
    );
    assert_eq!(t, ok("ok:trusted"));
    for hp in [
        HostPath::new(APP, K::VolumeBind, "./data", false),
        HostPath::new(APP, K::VolumeBind, "./sub", false),
        HostPath::new(APP, K::BuildContext, ".", true),
        HostPath::new(APP, K::BuildContext, "./src", true),
        HostPath::new(APP, K::AdditionalContext, "./data", true),
    ] {
        let (b, t) = one(hp.clone());
        assert_eq!(b, ok(LOCAL), "{hp:?}");
        assert_eq!(t, ok(LOCAL), "{hp:?}");
    }
    // The directory of a project holding its own `secrets/` is not lifted.
    let web = Env::web();
    let wfs = self::fs();
    assert_eq!(
        verdict_and_lift(&web, &wfs, std::slice::from_ref(&dir), &on),
        [(
            "floor:project_dir".to_string(),
            Some("baseline".to_string())
        )]
    );
    let f = env.findings(&fs, &[dir], &BTreeMap::new());
    assert_eq!(render(&decided(&f, &admin(), &fs)), [ADMIN]);
}

/// The directory itself is lifted of where it lies only: what a mount of it
/// carries is judged as ever. Read-write it covers compose's files
/// (`writable_contains_compose_file`); with a sub-project holding a
/// `secrets/` it contains that directory (`floor:secret_dir`). A bare
/// tenant is refused it earlier, at `floor:project_dir`.
#[test]
fn trusted_mode_judges_what_a_mount_of_the_directory_carries() {
    let on = trusted(Allowance::default());
    let refused = |rule: &str, lift: &str| vec![(rule.to_string(), Some(lift.to_string()))];
    let (env, fs) = nosec();
    assert_eq!(
        verdict_and_lift(
            &env,
            &fs,
            &[HostPath::new(APP, K::VolumeBind, ".", false)],
            &on
        ),
        refused(COMPOSE_FILE, "floor")
    );
    let (env, fs) = nosec_with_sub_secrets();
    let dir = [HostPath::new(APP, K::VolumeBind, ".", true)];
    assert_eq!(
        verdict_and_lift(&env, &fs, &dir, &on),
        refused("floor:secret_dir", "allowance:secret_mounts")
    );
    assert_eq!(
        verdict_and_lift(&env, &fs, &dir, &tenant(Allowance::default())),
        refused("floor:project_dir", "baseline")
    );
}

/// Every floor holds in trusted mode, with the lift it has for a bare
/// tenant: the mode changes no refusal it does not admit.
#[test]
fn trusted_mode_keeps_every_floor() {
    let (env, mut fs) = nosec_with_sub_secrets();
    fs.untrusted.insert("/pool1/docker/nosec/link");
    /// A case: its name, its paths and each report's `(verdict, lift)`
    /// (`""`: none).
    type FloorCase = (
        &'static str,
        Vec<HostPath>,
        Vec<(&'static str, &'static str)>,
    );
    let cases: Vec<FloorCase> = vec![
        (
            "another project's directory",
            vec![HostPath::new(APP, K::VolumeBind, "../web", true)],
            vec![("floor:other_project", "allowance:binds")],
        ),
        (
            "inside another project's directory",
            vec![HostPath::new(APP, K::VolumeBind, "../db/data", true)],
            vec![("not_allowed", "allowance:binds")],
        ),
        (
            "another project's secrets/",
            vec![HostPath::new(
                APP,
                K::EnvFile,
                "../db/secrets/creds.env",
                true,
            )],
            vec![("floor:foreign_secret", "floor")],
        ),
        (
            "a nested sub-project holding a secrets/",
            vec![HostPath::new(APP, K::VolumeBind, "./sub", true)],
            vec![("floor:secret_dir", "allowance:secret_mounts")],
        ),
        (
            "a sub-project's secrets/ bound whole",
            vec![HostPath::new(APP, K::VolumeBind, "./sub/secrets", true)],
            vec![("floor:secret_dir", "floor")],
        ),
        (
            "a writable mount of the project's compose file",
            vec![HostPath::new(APP, K::VolumeBind, "./compose.yml", false)],
            vec![("floor:project_file", "floor")],
        ),
        (
            "a writable mount above another mount's source",
            vec![
                HostPath::new(APP, K::VolumeBind, "./data", false),
                HostPath::new(Some("db"), K::VolumeBind, "./data/x", true),
            ],
            vec![
                ("writable_contains_mount", "allowance:secret_mounts"),
                (LOCAL, ""),
            ],
        ),
        (
            "a symlink in the tree",
            vec![HostPath::new(APP, K::VolumeBind, "./link", true)],
            vec![("symlink", "floor")],
        ),
        (
            "a host path the allowance does not list",
            vec![HostPath::new(APP, K::VolumeBind, "/etc", true)],
            vec![("not_allowed", "allowance:binds")],
        ),
        (
            "the host secret store",
            vec![HostPath::new(APP, K::VolumeBind, "/run/secrets", true)],
            vec![("floor:run_secrets", "baseline")],
        ),
        (
            "the docker socket",
            vec![HostPath::new(
                APP,
                K::VolumeBind,
                "/var/run/docker.sock",
                false,
            )],
            vec![("not_allowed", "allowance:binds")],
        ),
        (
            "the projects root above the tree",
            vec![HostPath::new(APP, K::VolumeBind, "/pool1/docker", true)],
            vec![("floor:project_dir", "allowance:secret_mounts")],
        ),
    ];
    let bare = tenant(Allowance::default());
    let on = trusted(Allowance::default());
    for (name, paths, want) in cases {
        let want: Vec<(String, Option<String>)> = want
            .iter()
            .map(|(r, l)| ((*r).to_string(), (!l.is_empty()).then(|| (*l).to_string())))
            .collect();
        let b = verdict_and_lift(&env, &fs, &paths, &bare);
        let t = verdict_and_lift(&env, &fs, &paths, &on);
        assert_eq!(t, want, "{name}");
        assert_eq!(t, b, "{name}: trusted differs from bare");
    }
}

/// A path the allowance lists outside the project works exactly as without
/// the flag, and the flag never stands in for a missing entry.
#[test]
fn trusted_mode_leaves_the_allowance_as_it_is() {
    let (env, fs) = nosec();
    let paths = [
        HostPath::new(APP, K::VolumeBind, "/pool1/media", true),
        HostPath::new(APP, K::VolumeBind, "/srv", true),
    ];
    let a = allowance(binds(vec![ro("/pool1/media")]), vec![]);
    let with = verdict_and_lift(&env, &fs, &paths, &tenant(a.clone()));
    let on = verdict_and_lift(&env, &fs, &paths, &trusted(a));
    assert_eq!(with, on);
    assert_eq!(on[0], (BINDS.to_string(), None));
    assert_eq!(
        on[1],
        (
            "not_allowed".to_string(),
            Some("allowance:binds".to_string())
        )
    );
}

/// One rule, `floor:secret_dir`, and two lifts for a bare tenant: a bind of
/// the project's own `secrets/` or of anything in it is `floor`, one of a
/// parent holding a `secrets/` is `allowance:secret_mounts`.
#[test]
fn a_bind_in_secrets_is_floor_and_one_above_them_is_secret_mounts() {
    let paths = |p: &str| [HostPath::new(APP, K::VolumeBind, p, true)];
    for (path, lift) in [
        ("./secrets", "floor"),
        ("./secrets/db.env", "floor"),
        ("/pool4", "allowance:secret_mounts"),
    ] {
        assert_eq!(
            verdict_and_lift(
                &Env::web(),
                &fs(),
                &paths(path),
                &tenant(Allowance::default())
            ),
            [("floor:secret_dir".to_string(), Some(lift.to_string()))],
            "{path}"
        );
    }
}
