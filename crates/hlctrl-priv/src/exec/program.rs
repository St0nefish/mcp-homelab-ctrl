//! Program resolution (§6.5): a closed set of programs, each with a
//! compiled-in candidate list per platform, verified before use.
//!
//! Nothing here reads `PATH`, the policy or a request. The only way to get a
//! [`ResolvedProgram`] in a production build is [`Programs::probe`], which
//! walks the static tables below; tests get fixture programs through
//! `Programs::for_tests`, which exists only under `cfg(test)`.
//!
//! A resolved program keeps the `O_PATH` fd its checks ran on, and the
//! child execs `/proc/self/fd/N` of that fd: the binary that was checked is
//! the binary that runs.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::io::Errno;

use crate::fsops::fixed;
use crate::fsops::stat::kind_of;
use crate::proto::ops::{Features, Platform};
use crate::proto::types::Kind;

/// Every program the helper may run. The catalogue (§11) needs exactly
/// these: `zfs share` runs `exportfs` itself, and `docker compose` is the
/// docker CLI's plugin (see [`Program::Docker`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Program {
    /// `zfs` (§11.6).
    Zfs,
    /// `zpool` (`zfs.pools`, §11.6).
    Zpool,
    /// `btrfs` (§11.7).
    Btrfs,
    /// The docker CLI (§11.9), and through it the compose plugin (§11.10),
    /// run as `docker compose …`. The child environment is cleared and
    /// `DOCKER_CONFIG=/root/.docker`, `HOME=/root` are set explicitly
    /// ([`super::cmd::base_env`]), and at probe time every directory the
    /// CLI searches for plugins, the `docker-compose` plugin in each, and
    /// `config.json` (whose `cliPluginsExtraDirs` adds directories) must
    /// pass the same ownership rules as a program binary
    /// ([`DOCKER_PLUGIN_DIRS`]); otherwise `docker` is unavailable.
    Docker,
    /// `git`, for `policy.sync` (§11.2) on the node's config clone. The child
    /// ignores the system and global git configuration
    /// ([`super::cmd::base_env`]). `git` is no `meta.hello` feature: an op
    /// that needs it reports its absence when called.
    Git,
    /// `curl`, for `helper.update` (§11.2) on Debian: the signed release and
    /// its signature, from the policy's registry only. Like `git`, no
    /// `meta.hello` feature.
    Curl,
    /// `systemctl`, for `helper.update` and `helper.update_status` on NixOS:
    /// `nixos-upgrade.service` only. No `meta.hello` feature.
    Systemctl,
    /// `sanoid` (a Perl script), for `sanoid.set` and `sanoid.remove` (§11.12):
    /// only to check a candidate configuration, with `--readonly` and a private
    /// `--configdir`, `--cache-dir` and `--run-dir`. No `meta.hello` feature.
    Sanoid,
    /// `ssh-keygen`, for `policy.sync` (§11.2) when the node pins policy signers
    /// ([`crate::ops::policy::CONFIG_SIGNERS_PATH`]): only `-Y find-principals`
    /// and `-Y verify -n git`, with the signers file and the signature passed
    /// as `/proc/self/fd/N` and the signed payload on stdin. No `meta.hello`
    /// feature: `policy.sync` reports its absence when the file is present.
    SshKeygen,
    /// `nvidia-smi`, for `system.stats`: two fixed queries, no value from a
    /// request. No `meta.hello` feature: a node without it reports no NVIDIA
    /// figures.
    NvidiaSmi,
    /// `k3s`, for the `kube.*` reads: only `k3s kubectl get --raw <path>`,
    /// with the helper's own read-only kubeconfig passed as
    /// `/proc/self/fd/N`. `k3s` and not `kubectl`, which k3s installs as a
    /// symlink to itself and tells apart by `argv[0]`: the helper runs a
    /// program by its canonical path. No `meta.hello` feature.
    K3s,
    /// A downloaded helper release staged next to the installed binary, run
    /// by `helper.update` (`--version`, `check-policy`) after its signature
    /// verified and before it is installed. It has no candidates, so
    /// [`Programs::probe`] never resolves it: the only way to run one is
    /// [`ResolvedProgram::staged`], which applies the same trust rules to the
    /// staged file.
    StagedHelper,
}

impl Program {
    pub const ALL: [Program; 12] = [
        Program::Zfs,
        Program::Zpool,
        Program::Btrfs,
        Program::Docker,
        Program::Git,
        Program::Curl,
        Program::Systemctl,
        Program::Sanoid,
        Program::SshKeygen,
        Program::NvidiaSmi,
        Program::K3s,
        Program::StagedHelper,
    ];

    /// The program's name, as error data names it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Program::Zfs => "zfs",
            Program::Zpool => "zpool",
            Program::Btrfs => "btrfs",
            Program::Docker => "docker",
            Program::Git => "git",
            Program::Curl => "curl",
            Program::Systemctl => "systemctl",
            Program::Sanoid => "sanoid",
            Program::SshKeygen => "ssh-keygen",
            Program::NvidiaSmi => "nvidia-smi",
            Program::K3s => "k3s",
            Program::StagedHelper => "hlctrl-priv (staged)",
        }
    }

    /// The `meta.hello` feature (§4.6) and `unavailable.data.feature` this
    /// program serves. `git`, `curl`, `systemctl`, `ssh-keygen`, `nvidia-smi` and the staged
    /// helper name only an `unavailable.data.feature`.
    pub const fn feature(self) -> &'static str {
        match self {
            Program::Zfs | Program::Zpool => "zfs",
            Program::Btrfs => "btrfs",
            Program::Docker => "docker",
            Program::Git => "git",
            Program::Curl => "curl",
            Program::Systemctl => "systemctl",
            Program::Sanoid => "sanoid",
            Program::SshKeygen => "ssh-keygen",
            Program::NvidiaSmi => "nvidia-smi",
            Program::K3s => "kubernetes",
            Program::StagedHelper => "update",
        }
    }

    /// The ordered candidate list for `platform` (the §6.5 table).
    pub const fn candidates(self, platform: Platform) -> &'static [&'static str] {
        match (self, platform) {
            (Program::Zfs, Platform::Debian) => &["/usr/sbin/zfs", "/sbin/zfs"],
            (Program::Zfs, Platform::Nixos) => &["/run/current-system/sw/bin/zfs"],
            (Program::Zpool, Platform::Debian) => &["/usr/sbin/zpool", "/sbin/zpool"],
            (Program::Zpool, Platform::Nixos) => &["/run/current-system/sw/bin/zpool"],
            (Program::Btrfs, Platform::Debian) => {
                &["/usr/bin/btrfs", "/bin/btrfs", "/usr/sbin/btrfs"]
            }
            (Program::Btrfs, Platform::Nixos) => &["/run/current-system/sw/bin/btrfs"],
            (Program::Docker, Platform::Debian) => &["/usr/bin/docker"],
            (Program::Docker, Platform::Nixos) => &["/run/current-system/sw/bin/docker"],
            (Program::Git, Platform::Debian) => &["/usr/bin/git"],
            (Program::Git, Platform::Nixos) => &["/run/current-system/sw/bin/git"],
            (Program::Curl, Platform::Debian) => &["/usr/bin/curl", "/bin/curl"],
            (Program::Curl, Platform::Nixos) => &["/run/current-system/sw/bin/curl"],
            (Program::Systemctl, Platform::Debian) => &["/usr/bin/systemctl", "/bin/systemctl"],
            (Program::Systemctl, Platform::Nixos) => &["/run/current-system/sw/bin/systemctl"],
            (Program::Sanoid, Platform::Debian) => &[
                "/usr/sbin/sanoid",
                "/usr/bin/sanoid",
                "/usr/local/sbin/sanoid",
            ],
            (Program::Sanoid, Platform::Nixos) => &["/run/current-system/sw/bin/sanoid"],
            (Program::SshKeygen, Platform::Debian) => &["/usr/bin/ssh-keygen"],
            (Program::SshKeygen, Platform::Nixos) => &["/run/current-system/sw/bin/ssh-keygen"],
            (Program::NvidiaSmi, Platform::Debian) => &["/usr/bin/nvidia-smi"],
            (Program::NvidiaSmi, Platform::Nixos) => &["/run/current-system/sw/bin/nvidia-smi"],
            (Program::K3s, Platform::Debian) => &["/usr/local/bin/k3s", "/usr/bin/k3s"],
            (Program::K3s, Platform::Nixos) => &["/run/current-system/sw/bin/k3s"],
            (Program::StagedHelper, _) => &[],
        }
    }

    fn index(self) -> usize {
        match self {
            Program::Zfs => 0,
            Program::Zpool => 1,
            Program::Btrfs => 2,
            Program::Docker => 3,
            Program::Git => 4,
            Program::Curl => 5,
            Program::Systemctl => 6,
            Program::Sanoid => 7,
            Program::SshKeygen => 8,
            Program::NvidiaSmi => 9,
            Program::K3s => 10,
            Program::StagedHelper => 11,
        }
    }
}

impl std::fmt::Display for Program {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The docker CLI's config directory, as the child environment fixes it.
pub const DOCKER_CONFIG_DIR: &str = "/root/.docker";

/// The docker CLI's compiled-in system plugin directories. Read from the
/// strings of a Docker CLI binary; the CLI also searches
/// `$DOCKER_CONFIG/cli-plugins` and `cliPluginsExtraDirs` from
/// `$DOCKER_CONFIG/config.json` (see §6.5 for what is verified).
pub const DOCKER_PLUGIN_DIRS: [&str; 4] = [
    "/usr/local/lib/docker/cli-plugins",
    "/usr/local/libexec/docker/cli-plugins",
    "/usr/lib/docker/cli-plugins",
    "/usr/libexec/docker/cli-plugins",
];

/// The compose plugin's file name in a plugin directory.
pub const COMPOSE_PLUGIN: &str = "docker-compose";

/// The only sticky, group-writable directory accepted on a program's path:
/// NixOS's store (`root:nixbld 1775`).
const STICKY_ALLOWED: &[&str] = &["/nix/store"];

/// `config.json` is read whole, up to this size.
const DOCKER_CONFIG_MAX: u64 = 1024 * 1024;

/// The node's platform (§6.5): `nixos` when `/etc/NIXOS` exists, otherwise
/// `debian`.
pub fn detect_platform() -> Platform {
    if fixed::lstat("/etc/NIXOS").is_ok() {
        Platform::Nixos
    } else {
        Platform::Debian
    }
}

/// A program whose binary passed the §6.5 checks. Only this module builds
/// one. It holds the `O_PATH` fd the checks ran on; the child execs that.
#[derive(Debug, Clone)]
pub struct ResolvedProgram {
    program: Program,
    platform: Platform,
    /// The canonical path of the verified binary (argv\[0\], and messages).
    path: String,
    fd: Arc<OwnedFd>,
}

impl ResolvedProgram {
    pub fn program(&self) -> Program {
        self.program
    }

    pub fn platform(&self) -> Platform {
        self.platform
    }

    /// The canonical path of the checked binary.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The `O_PATH` fd of the checked binary.
    pub(super) fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// Why a path was not trusted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CandidateRefusal {
    #[error("does not exist")]
    Missing,
    #[error("{syscall} failed: {errno}")]
    Syscall {
        syscall: &'static str,
        #[source]
        errno: Errno,
    },
    #[error("resolves to a path that is not UTF-8")]
    NotUtf8,
    #[error("{path} is a {found:?}, not a {expected}")]
    WrongKind {
        path: String,
        expected: &'static str,
        found: Kind,
    },
    #[error("{path} is owned by uid {uid}, not root")]
    Owner { path: String, uid: u32 },
    #[error("{path} has mode {mode:o}: group- or other-writable")]
    Writable { path: String, mode: u32 },
    #[error("{path} is not executable")]
    NotExecutable { path: String },
    /// The object changed between the open and the ancestor walk.
    #[error("{path} changed while it was being checked")]
    Changed { path: String },
}

/// Why the docker CLI's plugin search is not trusted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PluginRefusal {
    /// A plugin directory, the compose plugin, `config.json`, or the
    /// nearest existing ancestor of a missing one, failed the rules.
    #[error("{path}: {refusal}")]
    Path {
        path: String,
        #[source]
        refusal: CandidateRefusal,
    },
    /// `config.json` cannot be read as the CLI would, or names an extra
    /// plugin directory that is not an absolute UTF-8 path.
    #[error("{path}: {reason}")]
    Config { path: String, reason: String },
}

/// Why a program is unavailable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    /// Every candidate was refused.
    #[error("no usable candidate for {program}: {}", summary(.tried))]
    NoCandidate {
        program: Program,
        /// Each candidate tried, in order, with why it was refused.
        tried: Vec<(String, CandidateRefusal)>,
    },
    /// The binary passed, but the docker CLI's plugin search did not.
    #[error("{program}: the CLI plugin search is not trusted: {refusal}")]
    Plugins {
        program: Program,
        #[source]
        refusal: PluginRefusal,
    },
    /// The kernel lacks `close_range(CLOSE_RANGE_CLOEXEC)` (Linux 5.11), so
    /// no child could be started without leaking fds.
    #[error(
        "{program}: close_range(CLOSE_RANGE_CLOEXEC) is unavailable (Linux 5.11 or later is required): {errno}"
    )]
    CloseRange {
        program: Program,
        #[source]
        errno: Errno,
    },
}

impl ResolveError {
    pub fn program(&self) -> Program {
        match self {
            ResolveError::NoCandidate { program, .. }
            | ResolveError::Plugins { program, .. }
            | ResolveError::CloseRange { program, .. } => *program,
        }
    }
}

fn summary(tried: &[(String, CandidateRefusal)]) -> String {
    tried
        .iter()
        .map(|(c, r)| format!("{c}: {r}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Who may own what the checks trust, and the one sticky exception.
#[derive(Debug, Clone, Copy)]
struct Trust<'t> {
    /// A uid trusted besides root: 0 in production (so only root); the
    /// test's own uid in tests.
    owner: u32,
    /// Sticky directories accepted while group- or other-writable when the
    /// entry below them is trusted.
    sticky: &'t [&'t str],
}

const PRODUCTION: Trust<'static> = Trust {
    owner: 0,
    sticky: STICKY_ALLOWED,
};

/// Where the docker CLI looks for plugins.
#[derive(Debug, Clone, Copy)]
struct DockerPaths<'p> {
    config_dir: &'p str,
    system_dirs: &'p [&'p str],
}

const DOCKER_PATHS: DockerPaths<'static> = DockerPaths {
    config_dir: DOCKER_CONFIG_DIR,
    system_dirs: &DOCKER_PLUGIN_DIRS,
};

/// The resolved program set of this process: probed once, at start (§3.5).
#[derive(Debug, Clone)]
pub struct Programs {
    platform: Platform,
    entries: [Result<ResolvedProgram, ResolveError>; Program::ALL.len()],
}

impl Programs {
    /// Resolve every [`Program`] from its compiled-in candidates for
    /// `platform`, requiring root ownership (§6.5), check the docker CLI's
    /// plugin search, and check that the kernel can start a child without
    /// leaking fds (`close_range`).
    pub fn probe(platform: Platform) -> Self {
        Self::probe_with(
            platform,
            PRODUCTION,
            DOCKER_PATHS,
            super::spawn::close_range_support(),
        )
    }

    /// No program available: what a helper that runs no children reports.
    /// Names no path, so it is safe in production too.
    pub fn none(platform: Platform) -> Self {
        Self {
            platform,
            entries: Program::ALL.map(|program| {
                Err(ResolveError::NoCandidate {
                    program,
                    tried: Vec::new(),
                })
            }),
        }
    }

    fn probe_with(
        platform: Platform,
        trust: Trust<'_>,
        docker: DockerPaths<'_>,
        close_range: Result<(), Errno>,
    ) -> Self {
        Self {
            platform,
            entries: Program::ALL.map(|p| {
                if let Err(errno) = close_range {
                    return Err(ResolveError::CloseRange { program: p, errno });
                }
                let resolved =
                    resolve_candidates(p, platform, p.candidates(platform).iter().copied(), trust)?;
                if p == Program::Docker {
                    check_docker_plugins(docker, trust).map_err(|refusal| {
                        ResolveError::Plugins {
                            program: p,
                            refusal,
                        }
                    })?;
                }
                Ok(resolved)
            }),
        }
    }

    pub fn platform(&self) -> Platform {
        self.platform
    }

    /// The resolved program, or why it is unavailable.
    ///
    /// # Errors
    ///
    /// [`super::ExecError::Unavailable`], which becomes `unavailable` with
    /// `data.feature` at the wire.
    pub fn get(&self, program: Program) -> Result<&ResolvedProgram, super::ExecError> {
        self.entries[program.index()]
            .as_ref()
            .map_err(|e| super::ExecError::Unavailable {
                program,
                reason: e.clone(),
            })
    }

    /// The `meta.hello` features (§4.6) the resolved programs support.
    /// `zfs` needs both `zfs` and `zpool`. `nfsd_unlock` is not a program
    /// and is reported false here; `git` is no feature.
    pub fn features(&self) -> Features {
        let ok = |p: Program| self.entries[p.index()].is_ok();
        Features {
            zfs: ok(Program::Zfs) && ok(Program::Zpool),
            btrfs: ok(Program::Btrfs),
            docker: ok(Program::Docker),
            nfsd_unlock: false,
        }
    }

    /// Point programs at fixtures, unchecked. Test builds only: this is how
    /// the exec tests run `/bin/sh` scripts as `Program::Zfs`. It does not
    /// exist in a production build (`cfg(test)`), so no production code
    /// path can name a program by a runtime string.
    #[cfg(test)]
    pub(crate) fn for_tests(platform: Platform, fixtures: &[(Program, &str)]) -> Self {
        let mut p = Self::none(platform);
        for (program, path) in fixtures {
            let fd = fixed::open_program_candidate(path).expect("fixture program exists");
            p.entries[program.index()] = Ok(ResolvedProgram {
                program: *program,
                platform,
                path: (*path).to_string(),
                fd: Arc::new(fd),
            });
        }
        p
    }
}

/// Who may own a staged helper release ([`ResolvedProgram::staged`]) and
/// every directory above it. In production only root, with no sticky
/// exception; only tests can build another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingTrust {
    owner: u32,
    sticky: Vec<String>,
}

impl StagingTrust {
    /// Root only, no sticky directory accepted.
    pub fn root() -> Self {
        Self {
            owner: 0,
            sticky: Vec::new(),
        }
    }

    /// The uid trusted besides root (0 in production).
    pub fn owner(&self) -> u32 {
        self.owner
    }

    /// A test's own uid, and sticky directories (the temp root) accepted as
    /// `/nix/store` is for programs. Test builds only.
    #[cfg(test)]
    pub(crate) fn for_tests(owner: u32, sticky: Vec<String>) -> Self {
        Self { owner, sticky }
    }
}

impl ResolvedProgram {
    /// The staged helper release at `path`, as [`Program::StagedHelper`]: a
    /// regular executable file that passes the §6.5 rules a program does
    /// (owned by root, not group- or other-writable, every ancestor directory
    /// owned by root and not group- or other-writable, no symlink appearing
    /// after the open), and whose inode is `expect` (`st_dev`, `st_ino`): the
    /// file whose bytes the caller verified. The child execs the checked fd,
    /// as for every program.
    ///
    /// Only `helper.update` calls this, with a path it built from the
    /// installed binary's own path; nothing from a request reaches it.
    ///
    /// # Errors
    ///
    /// The [`CandidateRefusal`]; [`CandidateRefusal::Changed`] when the
    /// inode is not `expect`.
    pub fn staged(
        path: &str,
        platform: Platform,
        expect: (u64, u64),
        trust: &StagingTrust,
    ) -> Result<Self, CandidateRefusal> {
        let sticky: Vec<&str> = trust.sticky.iter().map(String::as_str).collect();
        let (fd, real) = check_path(
            path,
            Expect::Executable,
            Trust {
                owner: trust.owner,
                sticky: &sticky,
            },
        )?;
        let st = rustix::fs::fstat(&fd).map_err(|errno| CandidateRefusal::Syscall {
            syscall: "fstat",
            errno,
        })?;
        if (st.st_dev, st.st_ino) != expect {
            return Err(CandidateRefusal::Changed { path: real });
        }
        Ok(ResolvedProgram {
            program: Program::StagedHelper,
            platform,
            path: real,
            fd: Arc::new(fd),
        })
    }
}

/// The first candidate that passes §6.5, or every refusal.
fn resolve_candidates<'c>(
    program: Program,
    platform: Platform,
    candidates: impl Iterator<Item = &'c str>,
    trust: Trust<'_>,
) -> Result<ResolvedProgram, ResolveError> {
    let mut tried = Vec::new();
    for c in candidates {
        match check_path(c, Expect::Executable, trust) {
            Ok((fd, path)) => {
                return Ok(ResolvedProgram {
                    program,
                    platform,
                    path,
                    fd: Arc::new(fd),
                });
            }
            Err(r) => tried.push((c.to_string(), r)),
        }
    }
    Err(ResolveError::NoCandidate { program, tried })
}

/// The docker CLI's plugin search (§6.5): `config.json` (which may add
/// `cliPluginsExtraDirs`), `$DOCKER_CONFIG/cli-plugins`, the extra
/// directories and the system directories, and the `docker-compose` plugin
/// in each. Each that exists must pass the program rules (a directory, or
/// a regular executable / regular file); each that does not exist must have
/// a trusted nearest existing ancestor, so no one but root can create it.
fn check_docker_plugins(paths: DockerPaths<'_>, trust: Trust<'_>) -> Result<(), PluginRefusal> {
    let refuse = |path: &str| {
        let path = path.to_string();
        move |refusal| PluginRefusal::Path { path, refusal }
    };
    let config = format!("{}/config.json", paths.config_dir);
    let extra = match check_maybe_missing(&config, Expect::File, trust).map_err(refuse(&config))? {
        None => Vec::new(),
        Some(fd) => extra_plugin_dirs(&config, &fd)?,
    };
    let mut dirs = vec![format!("{}/cli-plugins", paths.config_dir)];
    dirs.extend(extra);
    dirs.extend(paths.system_dirs.iter().map(|d| (*d).to_string()));
    for dir in &dirs {
        if check_maybe_missing(dir, Expect::Dir, trust)
            .map_err(refuse(dir))?
            .is_some()
        {
            let plugin = format!("{dir}/{COMPOSE_PLUGIN}");
            check_maybe_missing(&plugin, Expect::Executable, trust).map_err(refuse(&plugin))?;
        }
    }
    Ok(())
}

/// `cliPluginsExtraDirs` from the checked `config.json` fd.
fn extra_plugin_dirs(path: &str, fd: &OwnedFd) -> Result<Vec<String>, PluginRefusal> {
    use std::io::Read as _;
    let config_err = |reason: String| PluginRefusal::Config {
        path: path.to_string(),
        reason,
    };
    let file = fixed::reopen(fd, rustix::fs::OFlags::RDONLY)
        .map_err(|e| config_err(format!("cannot open: {e}")))?;
    let mut bytes = Vec::new();
    std::fs::File::from(file)
        .take(DOCKER_CONFIG_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| config_err(format!("cannot read: {e}")))?;
    if bytes.len() as u64 > DOCKER_CONFIG_MAX {
        return Err(config_err(format!("larger than {DOCKER_CONFIG_MAX} bytes")));
    }
    // Only this one member is decoded; registry credentials in the same
    // file are skipped by serde, never held or reported (§10.7).
    #[derive(serde::Deserialize)]
    struct Config {
        #[serde(rename = "cliPluginsExtraDirs")]
        extra: Option<serde_json::Value>,
    }
    let cfg: Config =
        serde_json::from_slice(&bytes).map_err(|e| config_err(format!("not JSON: {e}")))?;
    drop(bytes);
    let dirs = match &cfg.extra {
        None | Some(serde_json::Value::Null) => return Ok(Vec::new()),
        Some(serde_json::Value::Array(a)) => a,
        Some(_) => return Err(config_err("cliPluginsExtraDirs is not an array".into())),
    };
    dirs.iter()
        .map(|d| match d.as_str() {
            Some(s) if s.starts_with('/') => Ok(s.to_string()),
            _ => Err(config_err(
                "cliPluginsExtraDirs holds an entry that is not an absolute path".into(),
            )),
        })
        .collect()
}

/// What a checked path must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// A regular file with an execute bit.
    Executable,
    /// A regular file.
    File,
    Dir,
}

const S_ISVTX: u32 = 0o1000;

impl Trust<'_> {
    /// Whether `uid` may own a trusted inode: root, or the injected owner.
    fn uid(&self, uid: u32) -> bool {
        uid == 0 || uid == self.owner
    }
}

/// [`check_path`] for a path that may be absent. Absent, its nearest
/// existing ancestor must be a trusted directory (so only root can create
/// the path); `Ok(None)` then.
fn check_maybe_missing(
    path: &str,
    expect: Expect,
    trust: Trust<'_>,
) -> Result<Option<OwnedFd>, CandidateRefusal> {
    match check_path(path, expect, trust) {
        Ok((fd, _)) => Ok(Some(fd)),
        Err(CandidateRefusal::Missing) => {
            let mut p = path;
            loop {
                let parent = match p.rfind('/') {
                    Some(0) | None => "/",
                    Some(i) => &p[..i],
                };
                match check_path(parent, Expect::Dir, trust) {
                    Ok(_) => return Ok(None),
                    Err(CandidateRefusal::Missing) if parent != "/" => p = parent,
                    Err(e) => return Err(e),
                }
            }
        }
        Err(e) => Err(e),
    }
}

/// Open `path` `O_PATH` (following its symlinks), canonicalize it through
/// the fd, and check the object and every ancestor directory of its real
/// path:
///
/// - the object is what `expect` says, owned by root, not group- or
///   other-writable;
/// - every ancestor is a directory owned by root and not group- or
///   other-writable — except a directory on `trust.sticky` (only
///   `/nix/store`, `root:nixbld 1775`), accepted when it is sticky and the
///   entry below it is root-owned: the sticky bit stops anyone but that
///   entry's owner renaming or removing it.
///
/// The real path is walked with `lstat`, so a symlink that appears in it
/// after the open is a refusal, and the object's (dev, ino) must equal the
/// opened fd's. Returns the fd and the real path.
fn check_path(
    path: &str,
    expect: Expect,
    trust: Trust<'_>,
) -> Result<(OwnedFd, String), CandidateRefusal> {
    let fd = fixed::open_program_candidate(path).map_err(|e| match e {
        Errno::NOENT | Errno::NOTDIR => CandidateRefusal::Missing,
        other => CandidateRefusal::Syscall {
            syscall: "open",
            errno: other,
        },
    })?;
    let fd_st = rustix::fs::fstat(&fd).map_err(|errno| CandidateRefusal::Syscall {
        syscall: "fstat",
        errno,
    })?;
    let real = fixed::fd_real_path(&fd).map_err(|errno| CandidateRefusal::Syscall {
        syscall: "readlink",
        errno,
    })?;
    let real = real.to_str().ok_or(CandidateRefusal::NotUtf8)?.to_string();
    if !real.starts_with('/') {
        return Err(CandidateRefusal::WrongKind {
            path: real,
            expected: "absolute path",
            found: Kind::Other,
        });
    }

    // The object.
    let st = lstat(&real)?;
    let kind = kind_of(st.st_mode);
    let (want, name) = match expect {
        Expect::Executable | Expect::File => (Kind::File, "regular file"),
        Expect::Dir => (Kind::Dir, "directory"),
    };
    if kind != want {
        return Err(CandidateRefusal::WrongKind {
            path: real,
            expected: name,
            found: kind,
        });
    }
    if (st.st_dev, st.st_ino) != (fd_st.st_dev, fd_st.st_ino) {
        return Err(CandidateRefusal::Changed { path: real });
    }
    check_owner_mode(&real, &st, trust, false)?;
    if expect == Expect::Executable && st.st_mode & 0o111 == 0 {
        return Err(CandidateRefusal::NotExecutable { path: real });
    }

    // Every ancestor, from the parent up to `/`.
    let mut child_uid = st.st_uid;
    let mut dir = real.as_str();
    while dir != "/" {
        let parent = match dir.rfind('/') {
            Some(0) | None => "/",
            Some(i) => &dir[..i],
        };
        let pst = lstat(parent)?;
        let pkind = kind_of(pst.st_mode);
        if pkind != Kind::Dir {
            return Err(CandidateRefusal::WrongKind {
                path: parent.to_string(),
                expected: "directory",
                found: pkind,
            });
        }
        let sticky_ok =
            trust.sticky.contains(&parent) && pst.st_mode & S_ISVTX != 0 && trust.uid(child_uid);
        check_owner_mode(parent, &pst, trust, sticky_ok)?;
        child_uid = pst.st_uid;
        dir = parent;
    }
    Ok((fd, real))
}

fn lstat(path: &str) -> Result<rustix::fs::Stat, CandidateRefusal> {
    fixed::lstat(path).map_err(|e| match e {
        Errno::NOENT => CandidateRefusal::Missing,
        errno => CandidateRefusal::Syscall {
            syscall: "lstat",
            errno,
        },
    })
}

fn check_owner_mode(
    path: &str,
    st: &rustix::fs::Stat,
    trust: Trust<'_>,
    writable_ok: bool,
) -> Result<(), CandidateRefusal> {
    if !trust.uid(st.st_uid) {
        return Err(CandidateRefusal::Owner {
            path: path.to_string(),
            uid: st.st_uid,
        });
    }
    let mode = st.st_mode & 0o7777;
    if mode & 0o022 != 0 && !writable_ok {
        return Err(CandidateRefusal::Writable {
            path: path.to_string(),
            mode,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "test fixtures are built with plain paths in a tempdir"
    )]

    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn own_uid() -> u32 {
        rustix::process::getuid().as_raw()
    }

    struct Fx {
        dir: tempfile::TempDir,
        /// The temp root's canonical path: `/tmp` is sticky 1777, and is
        /// admitted as such here the way `/nix/store` is in production.
        tmp_root: String,
    }

    impl Fx {
        /// `<tmp>/bin/prog`, mode 0755, owned by the test's uid. The
        /// tempdir itself is 0700.
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir(dir.path().join("bin")).unwrap();
            std::fs::set_permissions(
                dir.path().join("bin"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            let prog = dir.path().join("bin/prog");
            std::fs::write(&prog, b"#!/bin/sh\n").unwrap();
            std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
            let tmp_root = std::fs::canonicalize(std::env::temp_dir())
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            Fx { dir, tmp_root }
        }

        fn path(&self, rel: &str) -> String {
            self.dir.path().join(rel).to_str().unwrap().to_string()
        }

        fn sticky(&self) -> [&str; 2] {
            ["/nix/store", self.tmp_root.as_str()]
        }

        fn resolve(
            &self,
            candidates: &[&str],
            owner: u32,
        ) -> Result<ResolvedProgram, ResolveError> {
            let sticky = self.sticky();
            let owned: Vec<String> = candidates.iter().map(|c| self.path(c)).collect();
            resolve_candidates(
                Program::Zfs,
                Platform::Debian,
                owned.iter().map(String::as_str),
                Trust {
                    owner,
                    sticky: &sticky,
                },
            )
        }

        fn chmod(&self, rel: &str, mode: u32) {
            std::fs::set_permissions(self.path(rel), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }

        fn mkdir(&self, rel: &str, mode: u32) {
            std::fs::create_dir_all(self.path(rel)).unwrap();
            self.chmod(rel, mode);
        }

        fn write(&self, rel: &str, body: &[u8], mode: u32) {
            std::fs::write(self.path(rel), body).unwrap();
            self.chmod(rel, mode);
        }

        /// The plugin search against `<tmp>/docker` as `DOCKER_CONFIG` and
        /// `<tmp>/sys/{a,b}` as the system directories.
        fn plugins(&self) -> Result<(), PluginRefusal> {
            let sticky = self.sticky();
            let config = self.path("docker");
            let a = self.path("sys/a");
            let b = self.path("sys/b");
            check_docker_plugins(
                DockerPaths {
                    config_dir: &config,
                    system_dirs: &[&a, &b],
                },
                Trust {
                    owner: own_uid(),
                    sticky: &sticky,
                },
            )
        }
    }

    fn tried(e: &ResolveError) -> &[(String, CandidateRefusal)] {
        match e {
            ResolveError::NoCandidate { tried, .. } => tried,
            other => panic!("unexpected {other}"),
        }
    }

    /// The fixtures sit under the temp directory; its ancestors must pass
    /// the real rules for these tests to say anything.
    fn usable(fx: &Fx) -> bool {
        match fx.resolve(&["bin/prog"], own_uid()) {
            Ok(_) => true,
            Err(e) => {
                crate::test_require::skip(format!(
                    "the temp directory's ancestors fail §6.5 ({e})"
                ));
                false
            }
        }
    }

    #[test]
    fn a_safe_binary_resolves_to_its_canonical_path_and_keeps_its_fd() {
        let fx = Fx::new();
        if !usable(&fx) {
            return;
        }
        std::os::unix::fs::symlink(fx.path("bin/prog"), fx.path("bin/link")).unwrap();
        let r = fx.resolve(&["bin/missing", "bin/link"], own_uid()).unwrap();
        assert_eq!(r.path(), fx.path("bin/prog"));
        assert_eq!(r.program(), Program::Zfs);
        // The fd is the checked inode.
        let st = rustix::fs::fstat(r.fd()).unwrap();
        let on_disk = std::fs::metadata(fx.path("bin/prog")).unwrap();
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!((st.st_dev, st.st_ino), (on_disk.dev(), on_disk.ino()));
    }

    #[test]
    fn a_binary_not_owned_by_root_is_refused() {
        let fx = Fx::new();
        if !usable(&fx) {
            return;
        }
        let me = own_uid();
        if me == 0 {
            // Root owns the fixture, and root is always trusted.
            return;
        }
        // An injected root uid that is not the fixture's owner.
        let e = fx.resolve(&["bin/prog"], me + 1).unwrap_err();
        assert!(
            matches!(&tried(&e)[0].1, CandidateRefusal::Owner { uid, .. } if *uid == me),
            "{e}"
        );
    }

    #[test]
    fn a_writable_binary_is_refused() {
        let fx = Fx::new();
        if !usable(&fx) {
            return;
        }
        for mode in [0o775, 0o757] {
            fx.chmod("bin/prog", mode);
            let e = fx.resolve(&["bin/prog"], own_uid()).unwrap_err();
            assert!(
                matches!(&tried(&e)[0].1, CandidateRefusal::Writable { path, .. } if path.ends_with("bin/prog")),
                "{e}"
            );
        }
    }

    #[test]
    fn a_non_executable_or_non_regular_candidate_is_refused() {
        let fx = Fx::new();
        if !usable(&fx) {
            return;
        }
        fx.chmod("bin/prog", 0o644);
        let e = fx.resolve(&["bin/prog", "bin"], own_uid()).unwrap_err();
        assert!(
            matches!(tried(&e)[0].1, CandidateRefusal::NotExecutable { .. }),
            "{e}"
        );
        assert!(
            matches!(tried(&e)[1].1, CandidateRefusal::WrongKind { .. }),
            "{e}"
        );
    }

    #[test]
    fn a_writable_ancestor_directory_is_refused() {
        let fx = Fx::new();
        if !usable(&fx) {
            return;
        }
        fx.chmod("bin", 0o777);
        let e = fx.resolve(&["bin/prog"], own_uid()).unwrap_err();
        assert!(
            matches!(&tried(&e)[0].1, CandidateRefusal::Writable { path, .. } if path.ends_with("/bin")),
            "{e}"
        );
    }

    #[test]
    fn a_sticky_writable_directory_is_refused_unless_it_is_the_listed_one() {
        let fx = Fx::new();
        if !usable(&fx) {
            return;
        }
        // Sticky like /tmp or /nix/store, but not on the list: refused.
        fx.chmod("bin", 0o1777);
        let e = fx.resolve(&["bin/prog"], own_uid()).unwrap_err();
        assert!(
            matches!(&tried(&e)[0].1, CandidateRefusal::Writable { path, .. } if path.ends_with("/bin")),
            "{e}"
        );
        // The production list is exactly the store.
        assert_eq!(STICKY_ALLOWED, ["/nix/store"]);
        assert_eq!(PRODUCTION.sticky, ["/nix/store"]);
    }

    #[test]
    fn an_ancestor_owned_by_another_uid_is_refused() {
        let fx = Fx::new();
        if !usable(&fx) {
            return;
        }
        // Giving a directory away needs root; unprivileged runs check the
        // binary's owner (above) and the mode rules only.
        if own_uid() != 0 {
            crate::test_require::skip_needs_root("chown needs root");
            return;
        }
        std::os::unix::fs::chown(fx.path("bin"), Some(65534), None).unwrap();
        let e = fx.resolve(&["bin/prog"], 0).unwrap_err();
        assert!(
            matches!(&tried(&e)[0].1, CandidateRefusal::Owner { path, uid: 65534 } if path.ends_with("/bin")),
            "{e}"
        );
    }

    #[test]
    fn missing_candidates_report_every_refusal() {
        let fx = Fx::new();
        let e = fx.resolve(&["nope", "bin/nope"], own_uid()).unwrap_err();
        assert_eq!(tried(&e).len(), 2);
        assert!(
            tried(&e)
                .iter()
                .all(|(_, r)| *r == CandidateRefusal::Missing)
        );
    }

    // -----------------------------------------------------------------------
    // The docker CLI's plugin search
    // -----------------------------------------------------------------------

    /// A trusted layout: config dir with a config.json naming one extra
    /// dir, a compose plugin in one system dir.
    fn plugin_fx() -> Option<Fx> {
        let fx = Fx::new();
        if !usable(&fx) {
            return None;
        }
        fx.mkdir("docker", 0o700);
        fx.mkdir("sys/a", 0o755);
        fx.chmod("sys", 0o755);
        fx.mkdir("extra", 0o755);
        fx.write("sys/a/docker-compose", b"#!/bin/sh\n", 0o755);
        let cfg = format!(r#"{{"cliPluginsExtraDirs": ["{}"]}}"#, fx.path("extra"));
        fx.write("docker/config.json", cfg.as_bytes(), 0o600);
        Some(fx)
    }

    #[test]
    fn a_trusted_plugin_search_passes() {
        let Some(fx) = plugin_fx() else { return };
        // `sys/b` and `docker/cli-plugins` are missing under trusted
        // parents: nobody else can create them.
        fx.plugins().unwrap();
    }

    #[test]
    fn a_writable_plugin_dir_is_refused() {
        let Some(fx) = plugin_fx() else { return };
        fx.chmod("sys/a", 0o777);
        let e = fx.plugins().unwrap_err();
        assert!(
            matches!(&e, PluginRefusal::Path { refusal: CandidateRefusal::Writable { .. }, path } if path.ends_with("sys/a")),
            "{e}"
        );
    }

    #[test]
    fn a_missing_plugin_dir_under_a_writable_parent_is_refused() {
        let Some(fx) = plugin_fx() else { return };
        // `sys/b` does not exist, and `sys` would let anyone create it.
        fx.chmod("sys", 0o777);
        let e = fx.plugins().unwrap_err();
        assert!(
            matches!(&e, PluginRefusal::Path { refusal: CandidateRefusal::Writable { path: p, .. }, .. } if p.ends_with("/sys")),
            "{e}"
        );
    }

    #[test]
    fn a_writable_compose_plugin_is_refused() {
        let Some(fx) = plugin_fx() else { return };
        fx.chmod("sys/a/docker-compose", 0o777);
        let e = fx.plugins().unwrap_err();
        assert!(
            matches!(&e, PluginRefusal::Path { path, .. } if path.ends_with("sys/a/docker-compose")),
            "{e}"
        );
    }

    #[test]
    fn extra_plugin_dirs_from_config_json_are_checked() {
        let Some(fx) = plugin_fx() else { return };
        fx.chmod("extra", 0o777);
        let e = fx.plugins().unwrap_err();
        assert!(
            matches!(&e, PluginRefusal::Path { path, .. } if path.ends_with("/extra")),
            "{e}"
        );
        // A relative extra dir, or a malformed config, is refused too.
        for body in [
            r#"{"cliPluginsExtraDirs": ["rel"]}"#,
            "not json",
            r#"{"cliPluginsExtraDirs": "x"}"#,
        ] {
            fx.write("docker/config.json", body.as_bytes(), 0o600);
            assert!(
                matches!(fx.plugins(), Err(PluginRefusal::Config { .. })),
                "{body}"
            );
        }
        // A writable config.json is refused before it is read.
        fx.write("docker/config.json", b"{}", 0o666);
        assert!(matches!(
            fx.plugins(),
            Err(PluginRefusal::Path {
                refusal: CandidateRefusal::Writable { .. },
                ..
            })
        ));
    }

    #[test]
    fn an_untrusted_plugin_search_refuses_the_docker_feature() {
        let Some(fx) = plugin_fx() else { return };
        fx.chmod("sys/a", 0o777);
        // Every program resolves to the fixture binary; docker alone is
        // refused, with the plugin reason.
        let sticky = fx.sticky();
        let config = fx.path("docker");
        let a = fx.path("sys/a");
        let r = resolve_candidates(
            Program::Docker,
            Platform::Debian,
            [fx.path("bin/prog")].iter().map(String::as_str),
            Trust {
                owner: own_uid(),
                sticky: &sticky,
            },
        );
        assert!(r.is_ok());
        let e = check_docker_plugins(
            DockerPaths {
                config_dir: &config,
                system_dirs: &[&a],
            },
            Trust {
                owner: own_uid(),
                sticky: &sticky,
            },
        )
        .unwrap_err();
        let p = Programs {
            platform: Platform::Debian,
            entries: Program::ALL.map(|program| {
                if program == Program::Docker {
                    Err(ResolveError::Plugins {
                        program,
                        refusal: e.clone(),
                    })
                } else {
                    r.clone().map(|mut rp| {
                        rp.program = program;
                        rp
                    })
                }
            }),
        };
        let f = p.features();
        assert!(f.zfs && f.btrfs && !f.docker);
        let h = crate::proto::error::HelperError::from(p.get(Program::Docker).unwrap_err());
        assert_eq!(h.data["feature"], "docker");
    }

    #[test]
    fn without_close_range_nothing_is_available() {
        let p = Programs::probe_with(
            Platform::Debian,
            PRODUCTION,
            DOCKER_PATHS,
            Err(Errno::NOSYS),
        );
        assert_eq!(p.features(), Features::default());
        for prog in Program::ALL {
            assert!(matches!(
                p.entries[prog.index()],
                Err(ResolveError::CloseRange {
                    errno: Errno::NOSYS,
                    ..
                })
            ));
        }
    }

    #[test]
    fn production_probe_never_reports_an_unverified_program() {
        // Whatever this host has, every resolved path passed the checks
        // with owner 0, and features follow the resolved set.
        let p = Programs::probe(detect_platform());
        for prog in Program::ALL {
            if let Ok(r) = p.get(prog) {
                assert!(check_path(r.path(), Expect::Executable, PRODUCTION).is_ok());
            }
        }
        let f = p.features();
        assert_eq!(f.docker, p.get(Program::Docker).is_ok());
        assert!(!f.nfsd_unlock);
    }

    #[test]
    fn update_programs_have_fixed_candidates_and_the_staged_helper_none() {
        assert_eq!(
            Program::Curl.candidates(Platform::Debian),
            ["/usr/bin/curl", "/bin/curl"]
        );
        assert_eq!(
            Program::Curl.candidates(Platform::Nixos),
            ["/run/current-system/sw/bin/curl"]
        );
        assert_eq!(
            Program::Systemctl.candidates(Platform::Debian),
            ["/usr/bin/systemctl", "/bin/systemctl"]
        );
        assert_eq!(
            Program::Systemctl.candidates(Platform::Nixos),
            ["/run/current-system/sw/bin/systemctl"]
        );
        for platform in [Platform::Debian, Platform::Nixos] {
            assert!(Program::StagedHelper.candidates(platform).is_empty());
            // So the probe never resolves one: a staged release is reachable
            // only through `ResolvedProgram::staged`.
            assert!(
                Programs::probe(platform)
                    .get(Program::StagedHelper)
                    .is_err()
            );
        }
        // Every program has its own slot, names and feature.
        let mut seen = std::collections::BTreeSet::new();
        for p in Program::ALL {
            assert!(seen.insert(p.index()), "{p} shares a slot");
            assert_eq!(Program::ALL[p.index()], p);
            assert!(!p.as_str().is_empty() && !p.feature().is_empty());
        }
        assert_eq!(
            Program::SshKeygen.candidates(Platform::Debian),
            ["/usr/bin/ssh-keygen"]
        );
        assert_eq!(
            Program::SshKeygen.candidates(Platform::Nixos),
            ["/run/current-system/sw/bin/ssh-keygen"]
        );
        let f = Programs::for_tests(
            Platform::Debian,
            &[
                (Program::Curl, "/bin/sh"),
                (Program::Systemctl, "/bin/sh"),
                (Program::SshKeygen, "/bin/sh"),
                (Program::NvidiaSmi, "/bin/sh"),
            ],
        )
        .features();
        assert_eq!(
            f,
            Features::default(),
            "curl, systemctl, ssh-keygen and nvidia-smi are no feature"
        );
    }

    /// A staged file at `bin/prog` and its inode.
    fn staged_fx() -> Option<(Fx, (u64, u64), StagingTrust)> {
        use std::os::unix::fs::MetadataExt as _;
        let fx = Fx::new();
        if !usable(&fx) {
            return None;
        }
        let m = std::fs::metadata(fx.path("bin/prog")).unwrap();
        let trust = StagingTrust::for_tests(own_uid(), vec![fx.tmp_root.clone()]);
        Some((fx, (m.dev(), m.ino()), trust))
    }

    #[test]
    fn a_staged_release_passing_the_rules_resolves_as_the_staged_helper() {
        let Some((fx, inode, trust)) = staged_fx() else {
            return;
        };
        let r =
            ResolvedProgram::staged(&fx.path("bin/prog"), Platform::Debian, inode, &trust).unwrap();
        assert_eq!(r.program(), Program::StagedHelper);
        assert_eq!(r.path(), fx.path("bin/prog"));
        let st = rustix::fs::fstat(r.fd()).unwrap();
        assert_eq!((st.st_dev, st.st_ino), inode);
    }

    #[test]
    fn a_staged_release_that_is_not_the_verified_inode_is_refused() {
        let Some((fx, inode, trust)) = staged_fx() else {
            return;
        };
        let e = ResolvedProgram::staged(
            &fx.path("bin/prog"),
            Platform::Debian,
            (inode.0, inode.1 + 1),
            &trust,
        )
        .unwrap_err();
        assert!(matches!(e, CandidateRefusal::Changed { .. }), "{e}");
        // A symlink to it names the same inode, but resolves to its real
        // path; a symlink to anything else is another inode.
        std::os::unix::fs::symlink(fx.path("bin/prog"), fx.path("bin/link")).unwrap();
        let r =
            ResolvedProgram::staged(&fx.path("bin/link"), Platform::Debian, inode, &trust).unwrap();
        assert_eq!(r.path(), fx.path("bin/prog"));
    }

    #[test]
    fn a_staged_release_failing_the_program_rules_is_refused() {
        let Some((fx, inode, trust)) = staged_fx() else {
            return;
        };
        let staged =
            || ResolvedProgram::staged(&fx.path("bin/prog"), Platform::Debian, inode, &trust);
        fx.chmod("bin/prog", 0o700 | 0o020);
        assert!(matches!(staged(), Err(CandidateRefusal::Writable { .. })));
        fx.chmod("bin/prog", 0o644);
        assert!(matches!(
            staged(),
            Err(CandidateRefusal::NotExecutable { .. })
        ));
        fx.chmod("bin/prog", 0o755);
        fx.chmod("bin", 0o777);
        assert!(
            matches!(staged(), Err(CandidateRefusal::Writable { path, .. }) if path.ends_with("/bin"))
        );
        fx.chmod("bin", 0o755);
        // Root-only trust refuses a file the test's uid owns.
        if own_uid() != 0 {
            let e = ResolvedProgram::staged(
                &fx.path("bin/prog"),
                Platform::Debian,
                inode,
                &StagingTrust::root(),
            )
            .unwrap_err();
            assert!(matches!(e, CandidateRefusal::Owner { .. }), "{e}");
        }
        assert!(staged().is_ok());
    }

    #[test]
    fn none_has_no_program() {
        let p = Programs::none(Platform::Debian);
        for prog in Program::ALL {
            assert!(p.get(prog).is_err());
        }
        assert_eq!(p.features(), Features::default());
    }
}
