//! `host.ref_scan` (§11.13): which of the node's own configuration files
//! name a project's paths or addresses.
//!
//! The places are compiled in ([`RefScope`]'s directories), read beneath
//! the host's `/` through the resolved fds every other op uses, so no
//! symlink on the way to a scope directory is followed. Inside a scope a
//! symlink is followed once, and only when its target lies in the same
//! scope or in `/nix/store` (a match there is marked `managed: nix`). A
//! file the floor or the path policy keeps from an admin's read (the
//! helper's own credentials among them) is skipped, never read. Matching
//! is a literal byte search with boundary checks, never a pattern, and only
//! matched lines leave, cut and scrubbed with the node-wide set (§8.2).

use std::collections::BTreeSet;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;

use rustix::fs::FileType;

use super::caller::{Caller, CallerKind};
use super::scrub::Secrets;
use super::{Runtime, denied, helper_error, path_decision, path_floor};
use crate::exec::scrub::SecretSet;
use crate::fsops::dir::{read_entries, read_link};
use crate::fsops::edit::Verified;
use crate::fsops::resolve::{DIR_RDONLY, PATH_NOFOLLOW, fstat, open_beneath};
use crate::fsops::stat::kind_of;
use crate::guard::{Decision, Operation};
use crate::path::NormPath;
use crate::proto::error::HelperError;
use crate::proto::host_ops::{
    HostRefScan, Managed, Needle, REF_BYTES_MAX, REF_FILE_BYTES_MAX, REF_FILES_MAX,
    REF_MATCHES_MAX, REF_SKIPPED_MAX, REF_TEXT_MAX, RefMatch, RefScanParams, RefScanResult,
    RefScope, RefSkip, SkipWhy,
};
use crate::proto::types::Kind;
use crate::server::Dispatcher;

/// The unit directories `systemd_units` reads, and `unit_exec_targets`
/// reads the units of.
const UNIT_DIRS: &[&str] = &["/etc/systemd/system", "/usr/local/lib/systemd/system"];
/// `/nix/store`: a symlink into it is followed, and a match in it marked.
const NIX_STORE: &str = "/nix/store";
/// The most entries read from one directory.
const DIR_ENTRIES_MAX: usize = 4096;
/// The most `Exec*=` / `EnvironmentFile=` targets collected.
const EXEC_TARGETS_MAX: usize = 500;

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    let r = rt.clone();
    d.register::<HostRefScan, _>(move |_ctx, p| {
        let caller = Caller::of(&p.role);
        if caller.kind() != CallerKind::Admin {
            return Err(denied(
                super::compose::ADMIN_ONLY,
                "host.ref_scan",
                "host.ref_scan reads the node's own configuration; it is the admin's",
            ));
        }
        let host = r.roots.host().map_err(|e| helper_error(e, "/"))?;
        ref_scan(&r, host.fd.as_fd(), &p)
    });
}

/// One scope's places: directories walked to `depth` levels, and single
/// files.
struct Places {
    dirs: Vec<(String, usize)>,
    files: Vec<String>,
}

fn places(rt: &Runtime, scope: RefScope) -> Option<Places> {
    let d = |v: &[(&str, usize)]| v.iter().map(|(p, n)| ((*p).to_string(), *n)).collect();
    Some(match scope {
        RefScope::SystemdUnits => Places {
            dirs: UNIT_DIRS.iter().map(|p| ((*p).to_string(), 3)).collect(),
            files: Vec::new(),
        },
        // Collected from the units ([`exec_targets`]).
        RefScope::UnitExecTargets => Places {
            dirs: Vec::new(),
            files: Vec::new(),
        },
        RefScope::SystemdNetwork => Places {
            dirs: d(&[("/etc/systemd/network", 2)]),
            files: Vec::new(),
        },
        RefScope::Cron => Places {
            dirs: d(&[("/etc/cron.d", 1), ("/var/spool/cron/crontabs", 1)]),
            files: vec!["/etc/crontab".to_string()],
        },
        RefScope::LocalBin => Places {
            dirs: d(&[("/usr/local/bin", 1), ("/usr/local/sbin", 1)]),
            files: Vec::new(),
        },
        RefScope::Sanoid => Places {
            dirs: Vec::new(),
            files: vec![format!(
                "{}/{}",
                rt.policy.sanoid()?.dir(),
                crate::policy::SANOID_CONF_NAME
            )],
        },
        RefScope::SshAuthorizedKeys => Places {
            dirs: d(&[("/etc/ssh/authorized_keys.d", 1)]),
            files: Vec::new(),
        },
    })
}

/// The call's state: budgets, findings, what was read.
struct Scan<'a> {
    rt: &'a Runtime,
    base: BorrowedFd<'a>,
    needles: &'a [Needle],
    set: Arc<SecretSet>,
    out: RefScanResult,
    bytes: u64,
    /// Every file read, by its real path, so none is read twice.
    seen: BTreeSet<String>,
    /// The `Exec*=` / `EnvironmentFile=` targets of the units read.
    exec_targets: BTreeSet<String>,
    collect_exec: bool,
    /// The unit directories are being read: their files' `Exec*=` and
    /// `EnvironmentFile=` lines are collected.
    in_units: bool,
}

/// `host.ref_scan` beneath `base`, the host's `/` (a fixture directory in
/// tests).
///
/// # Errors
///
/// Only a failure to build the scrub set; every file-level problem is a
/// `skipped` entry.
pub fn ref_scan(
    rt: &Runtime,
    base: BorrowedFd<'_>,
    p: &RefScanParams,
) -> Result<RefScanResult, HelperError> {
    let secrets = Secrets::node(rt);
    let scrub_incomplete = secrets.is_incomplete();
    let mut scan = Scan {
        rt,
        base,
        needles: p.needles.as_slice(),
        set: secrets.set()?,
        out: RefScanResult::default(),
        bytes: 0,
        seen: BTreeSet::new(),
        exec_targets: BTreeSet::new(),
        collect_exec: p.scopes.contains(RefScope::UnitExecTargets),
        in_units: false,
    };
    // The units are read once for both unit scopes: as `systemd_units` when
    // that was asked, else only for their exec targets.
    let unit_scope = if p.scopes.contains(RefScope::SystemdUnits) {
        Some(RefScope::SystemdUnits)
    } else if scan.collect_exec {
        Some(RefScope::UnitExecTargets)
    } else {
        None
    };
    if let Some(scope) = unit_scope {
        scan.in_units = true;
        for dir in UNIT_DIRS {
            scan.walk(scope, dir, dir, 3, scope == RefScope::SystemdUnits);
        }
        scan.in_units = false;
    }
    for scope in p.scopes.iter() {
        match scope {
            RefScope::SystemdUnits | RefScope::UnitExecTargets => {}
            _ => match places(rt, scope) {
                None => scan.skip(scope, "sanoid", SkipWhy::NoSanoid),
                Some(pl) => {
                    for f in &pl.files {
                        scan.file(scope, f, None, true);
                    }
                    for (dir, depth) in &pl.dirs {
                        scan.walk(scope, dir, dir, *depth, true);
                    }
                }
            },
        }
    }
    if scan.collect_exec {
        let targets: Vec<String> = std::mem::take(&mut scan.exec_targets).into_iter().collect();
        for t in targets {
            scan.file(RefScope::UnitExecTargets, &t, None, true);
        }
    }
    let mut out = scan.out;
    out.scrub_incomplete = scrub_incomplete;
    Ok(out)
}

impl Scan<'_> {
    fn skip(&mut self, scope: RefScope, path: &str, why: SkipWhy) {
        if self.out.skipped.len() >= REF_SKIPPED_MAX {
            self.out.skipped_truncated = true;
            return;
        }
        self.out.skipped.push(RefSkip {
            scope,
            path: path.to_string(),
            why,
        });
    }

    /// `abs` relative to the base, for `openat2`.
    fn rel(abs: &str) -> &str {
        abs.trim_start_matches('/')
    }

    /// Walk `dir` (an absolute path in `scope_root`'s tree) to `depth`
    /// levels. A directory that does not exist is no finding.
    fn walk(&mut self, scope: RefScope, scope_root: &str, dir: &str, depth: usize, search: bool) {
        let fd = match open_beneath(self.base, Self::rel(dir), DIR_RDONLY, "scope directory") {
            Ok(fd) => fd,
            Err(crate::fsops::FsOpError::NotFound { .. }) => return,
            Err(_) => return self.skip(scope, dir, SkipWhy::Unreadable),
        };
        let entries = match read_entries(fd.as_fd(), DIR_ENTRIES_MAX) {
            Ok(e) => e,
            Err(_) => return self.skip(scope, dir, SkipWhy::Unreadable),
        };
        if entries.more {
            self.skip(scope, dir, SkipWhy::Budget);
        }
        let mut names: Vec<String> = entries
            .entries
            .into_iter()
            .filter_map(|e| e.name.ok())
            .collect();
        names.sort();
        for name in names {
            let path = format!("{dir}/{name}");
            let st = match crate::fsops::resolve::stat_name(fd.as_fd(), &name) {
                Ok(Some(st)) => st,
                Ok(None) => continue,
                Err(_) => {
                    self.skip(scope, &path, SkipWhy::Unreadable);
                    continue;
                }
            };
            match FileType::from_raw_mode(st.st_mode) {
                FileType::Directory if depth > 1 => {
                    self.walk(scope, scope_root, &path, depth - 1, search);
                }
                FileType::Directory => {}
                FileType::RegularFile => self.file(scope, &path, None, search),
                FileType::Symlink => match read_link(fd.as_fd(), &name) {
                    Ok(target) => self.follow(scope, scope_root, dir, &path, &target, search),
                    Err(_) => self.skip(scope, &path, SkipWhy::Unreadable),
                },
                _ => self.skip(scope, &path, SkipWhy::NotRegular),
            }
        }
    }

    /// A symlink at `path` in `dir` pointing at `target`: read the target
    /// when it lies beneath `scope_root` or in `/nix/store`, else count it.
    fn follow(
        &mut self,
        scope: RefScope,
        scope_root: &str,
        dir: &str,
        path: &str,
        target: &str,
        search: bool,
    ) {
        let joined = if target.starts_with('/') {
            target.to_string()
        } else {
            format!("{dir}/{target}")
        };
        let Ok(real) = NormPath::parse(&joined) else {
            self.out.symlinks_outside += 1;
            return;
        };
        let real = real.to_string();
        let within = |root: &str| real == root || real.starts_with(&format!("{root}/"));
        if within(scope_root) || within(NIX_STORE) {
            self.file(scope, &real, Some(path), search);
        } else {
            self.out.symlinks_outside += 1;
        }
    }

    /// Read the regular file `real` (no symlink anywhere on its path) and
    /// search it; `shown` is the symlink's own path when one led here.
    fn file(&mut self, scope: RefScope, real: &str, shown: Option<&str>, search: bool) {
        let path = shown.unwrap_or(real).to_string();
        if !self.seen.insert(real.to_string()) {
            return;
        }
        let Ok(abs) = NormPath::parse(real) else {
            return self.skip(scope, &path, SkipWhy::Unreadable);
        };
        // The admin's read rules: a block, a floor rule that keeps content
        // from a read, or the helper's own files.
        let refused = path_floor(
            self.rt,
            &abs,
            None,
            Operation::Read,
            CallerKind::Admin,
            true,
        )
        .is_some()
            || matches!(
                path_decision(self.rt, &abs, Operation::Read, CallerKind::Admin),
                Decision::Deny(_)
            );
        if refused {
            return self.skip(scope, &path, SkipWhy::Refused);
        }
        if self.out.files_read as usize >= REF_FILES_MAX {
            return self.skip(scope, &path, SkipWhy::Budget);
        }
        let fd = match open_beneath(self.base, Self::rel(real), PATH_NOFOLLOW, "file") {
            Ok(fd) => fd,
            Err(crate::fsops::FsOpError::NotFound { .. }) => return,
            Err(_) => return self.skip(scope, &path, SkipWhy::Unreadable),
        };
        let Ok(st) = fstat(fd.as_fd()) else {
            return self.skip(scope, &path, SkipWhy::Unreadable);
        };
        if kind_of(st.st_mode) != Kind::File {
            return self.skip(scope, &path, SkipWhy::NotRegular);
        }
        let size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
        if size > REF_FILE_BYTES_MAX {
            return self.skip(scope, &path, SkipWhy::TooLarge);
        }
        if self.bytes + size > REF_BYTES_MAX {
            return self.skip(scope, &path, SkipWhy::Budget);
        }
        let bytes = match Verified::regular(fd, st, "file").and_then(|v| v.read_all("file")) {
            Ok((b, _)) => b,
            Err(_) => return self.skip(scope, &path, SkipWhy::Unreadable),
        };
        self.out.files_read += 1;
        self.bytes += bytes.len() as u64;
        if bytes.len() as u64 > REF_FILE_BYTES_MAX {
            return self.skip(scope, &path, SkipWhy::TooLarge);
        }
        if bytes.contains(&0) {
            return self.skip(scope, &path, SkipWhy::Binary);
        }
        let managed = (real == NIX_STORE || real.starts_with(&format!("{NIX_STORE}/")))
            .then_some(Managed::Nix);
        for (i, raw) in bytes.split_inclusive(|b| *b == b'\n').enumerate() {
            let line = crate::line::strip_line_ending_bytes(raw);
            if self.collect_exec
                && self.in_units
                && self.exec_targets.len() < EXEC_TARGETS_MAX
                && let Some(t) = exec_target(line)
            {
                self.exec_targets.insert(t);
            }
            if search {
                self.search(scope, &path, i, line, managed);
            }
        }
    }

    fn search(
        &mut self,
        scope: RefScope,
        path: &str,
        i: usize,
        line: &[u8],
        managed: Option<Managed>,
    ) {
        let hit: Vec<u8> = self
            .needles
            .iter()
            .enumerate()
            .filter(|(_, n)| names(line, n))
            .filter_map(|(k, _)| u8::try_from(k).ok())
            .collect();
        if hit.is_empty() {
            return;
        }
        if self.out.matches.len() >= REF_MATCHES_MAX {
            self.out.truncated = true;
            return;
        }
        let cut = &line[..line.len().min(REF_TEXT_MAX)];
        let mut text = String::from_utf8_lossy(cut).into_owned();
        let before = text.clone();
        self.set.scrub_in_place(&mut text);
        if text != before {
            self.out.redactions += 1;
        }
        self.out.matches.push(RefMatch {
            scope,
            path: path.to_string(),
            line: u32::try_from(i + 1).unwrap_or(u32::MAX),
            text,
            needles: hit,
            managed,
        });
    }
}

/// Whether `line` names `needle` at a boundary.
pub fn names(line: &[u8], needle: &Needle) -> bool {
    let lit = needle.literal().as_bytes();
    let mut from = 0;
    while let Some(at) = find(&line[from..], lit) {
        let start = from + at;
        let end = start + lit.len();
        let before = start.checked_sub(1).map(|i| line[i]);
        let after = line.get(end).copied();
        let ok = match needle {
            Needle::Path(_) => {
                before.is_none_or(|b| !(b.is_ascii_alphanumeric() || b"._-/".contains(&b)))
                    && after.is_none_or(|b| b"/\"': \t".contains(&b))
            }
            Needle::Ipv4(_) => {
                before.is_none_or(|b| !(b.is_ascii_digit() || b == b'.'))
                    && after.is_none_or(|b| !(b.is_ascii_digit() || b == b'.'))
            }
        };
        if ok {
            return true;
        }
        from = start + 1;
    }
    false
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The absolute path an `Exec*=` or `EnvironmentFile=` line of a unit
/// names, if any: the value's first word, after the prefixes systemd
/// allows there (`-@:+!` for a command, `-` for an environment file).
pub fn exec_target(line: &[u8]) -> Option<String> {
    let line = std::str::from_utf8(line)
        .ok()?
        .trim_start_matches([' ', '\t']);
    let (key, value) = line.split_once('=')?;
    let key = key.trim_end_matches([' ', '\t']);
    let value = value.trim_start_matches([' ', '\t']);
    let value = if key.starts_with("Exec") {
        value.trim_start_matches(['-', '@', ':', '+', '!'])
    } else if key == "EnvironmentFile" {
        value.trim_start_matches('-')
    } else {
        return None;
    };
    let word = value.split([' ', '\t']).next()?;
    let p = NormPath::parse(word).ok()?;
    (word.starts_with('/') && p.depth() > 0).then(|| p.to_string())
}
#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        clippy::unwrap_used,
        reason = "test fixtures are built with plain paths in a tempdir"
    )]

    use std::os::fd::OwnedFd;
    use std::path::Path;

    use super::*;
    use crate::compose::project::ComposeProjectResolver;
    use crate::exec::Programs;
    use crate::fsops::accounts::AccountDb;
    use crate::fsops::resolve::{Roots, open_dir_nosymlink};
    use crate::lock::{LockDirs, Locker};
    use crate::policy::load::parse_policy;
    use crate::proto::host_ops::{Ipv4Needle, NeedlePath, Needles, Scopes};
    use crate::proto::ops::Platform;
    use crate::proto::role::Role;

    struct Fx {
        dir: tempfile::TempDir,
        rt: Runtime,
        base: OwnedFd,
    }

    fn write(t: &Path, rel: &str, body: &[u8]) {
        let p = t.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    /// A fake host beneath `<tmp>/host`, and a projects root `<tmp>/apps`
    /// whose project `web` holds the secret `hunter2-secret`.
    fn fixture(extra_policy: &str) -> Option<Fx> {
        let dir = tempfile::tempdir().unwrap();
        let t = std::fs::canonicalize(dir.path()).unwrap();
        write(&t, "apps/web/compose.yaml", b"services: {}\n");
        write(&t, "apps/web/secrets/pw", b"hunter2-secret\n");
        let h = t.join("host");
        write(
            &h,
            "etc/systemd/system/drip.service",
            b"[Service]\nExecStart=-/usr/local/bin/drip.sh --dir /srv/media\nEnvironment=PW=hunter2-secret /srv/media\nEnvironmentFile=-/etc/default/drip\n",
        );
        write(
            &h,
            "etc/systemd/system/drip.service.d/override.conf",
            b"[Service]\nWorkingDirectory=/srv/media\n",
        );
        std::fs::create_dir_all(h.join("etc/systemd/system/multi-user.target.wants")).unwrap();
        std::os::unix::fs::symlink(
            "/lib/systemd/system/other.service",
            h.join("etc/systemd/system/multi-user.target.wants/other.service"),
        )
        .unwrap();
        write(
            &h,
            "nix/store/abc-unit/nixed.service",
            b"ExecStart=/nix/store/abc/bin/run /srv/media\n",
        );
        std::os::unix::fs::symlink(
            "/nix/store/abc-unit/nixed.service",
            h.join("etc/systemd/system/nixed.service"),
        )
        .unwrap();
        write(
            &h,
            "usr/local/bin/drip.sh",
            b"#!/bin/sh\ncd /srv/media-tools\nrsync /srv/media/ /backup\n",
        );
        write(&h, "etc/default/drip", b"DIR=\"/srv/media\"\n");
        write(&h, "usr/local/bin/blob", b"/srv/media\0binary\n");
        write(&h, "usr/local/bin/huge", &vec![b'x'; 300 * 1024]);
        write(&h, "etc/cron.d/job", b"* * * * * root /srv/media/run\n");
        write(&h, "etc/cron.d/blocked", b"/srv/media\n");
        write(
            &h,
            "etc/systemd/network/10-x.network",
            b"Address=10.0.0.5/24\nGateway=10.0.0.50\n",
        );
        write(
            &h,
            "etc/sanoid/sanoid.conf",
            b"# /srv/media\n[pool/srv/media]\n",
        );
        let uid = rustix::process::getuid().as_raw();
        let yaml = format!(
            "version: 1\npeer_uid: {uid}\nroots:\n  apps:\n    path: \"{a}\"\n    projects: true\n\
             fs:\n  block_paths: [\"/etc/cron.d/blocked\"]\n{extra_policy}",
            a = t.join("apps").display(),
        );
        let policy = parse_policy(&yaml).expect("fixture policy is valid");
        let roots = match Roots::open(&policy) {
            Ok(r) => r,
            Err((name, e)) => {
                crate::test_require::skip(format!("root {name} did not open ({e})"));
                return None;
            }
        };
        let rt = Runtime {
            policy,
            digest: "sha256:test".to_string(),
            policy_path: "/etc/hlctrl/policy.yaml".to_string(),
            roots,
            accounts: AccountDb::system(),
            projects: Box::new(ComposeProjectResolver::new(Arc::new(Programs::none(
                Platform::Debian,
            )))),
            locker: Locker::new(LockDirs::new(t.join("locks"), t.join("holders"))),
            programs: Arc::new(Programs::none(Platform::Debian)),
            baseline: crate::baseline::store::BaselineStore::system(),
        };
        let base = open_dir_nosymlink(&NormPath::parse(&h.display().to_string()).unwrap()).unwrap();
        Some(Fx { dir, rt, base })
    }

    fn params(needles: Vec<Needle>, scopes: Vec<RefScope>) -> RefScanParams {
        RefScanParams {
            needles: Needles::new(needles).unwrap(),
            scopes: Scopes::new(scopes).unwrap(),
            role: Role::Admin,
        }
    }

    fn media() -> Needle {
        Needle::Path(NeedlePath::parse("/srv/media").unwrap())
    }

    fn found(r: &RefScanResult) -> Vec<(RefScope, &str, u32)> {
        r.matches
            .iter()
            .map(|m| (m.scope, m.path.as_str(), m.line))
            .collect()
    }

    #[test]
    fn units_and_their_exec_targets_are_searched_at_path_boundaries() {
        let Some(fx) = fixture("") else { return };
        let r = ref_scan(
            &fx.rt,
            fx.base.as_fd(),
            &params(
                vec![media()],
                vec![RefScope::SystemdUnits, RefScope::UnitExecTargets],
            ),
        )
        .unwrap();
        assert_eq!(
            found(&r),
            vec![
                (
                    RefScope::SystemdUnits,
                    "/etc/systemd/system/drip.service",
                    2
                ),
                (
                    RefScope::SystemdUnits,
                    "/etc/systemd/system/drip.service",
                    3
                ),
                (
                    RefScope::SystemdUnits,
                    "/etc/systemd/system/drip.service.d/override.conf",
                    2
                ),
                (
                    RefScope::SystemdUnits,
                    "/etc/systemd/system/nixed.service",
                    1
                ),
                (RefScope::UnitExecTargets, "/etc/default/drip", 1),
                // `/srv/media-tools` on line 2 is not `/srv/media`.
                (RefScope::UnitExecTargets, "/usr/local/bin/drip.sh", 3),
            ]
        );
        // The secret on line 3 is scrubbed; the nix-managed unit is marked.
        assert!(!r.matches[1].text.contains("hunter2-secret"), "{r:?}");
        assert_eq!(r.redactions, 1);
        assert_eq!(r.matches[3].managed, Some(Managed::Nix));
        assert!(r.matches[0].managed.is_none());
        // The enablement link into /lib is counted, not read.
        assert_eq!(r.symlinks_outside, 1);
        drop(fx.dir);
    }

    #[test]
    fn caps_binary_files_blocks_and_addresses() {
        let Some(fx) = fixture("") else { return };
        let addr = Needle::Ipv4(Ipv4Needle::parse("10.0.0.5").unwrap());
        let r = ref_scan(
            &fx.rt,
            fx.base.as_fd(),
            &params(
                vec![media(), addr],
                vec![RefScope::LocalBin, RefScope::Cron, RefScope::SystemdNetwork],
            ),
        )
        .unwrap();
        assert_eq!(
            found(&r),
            vec![
                (RefScope::LocalBin, "/usr/local/bin/drip.sh", 3),
                (RefScope::Cron, "/etc/cron.d/job", 1),
                (
                    RefScope::SystemdNetwork,
                    "/etc/systemd/network/10-x.network",
                    1
                ),
            ]
        );
        assert_eq!(r.matches[2].needles, vec![1]);
        let why = |p: &str| {
            r.skipped
                .iter()
                .find(|s| s.path == p)
                .map(|s| s.why)
                .unwrap_or_else(|| panic!("{p} not skipped: {r:?}"))
        };
        assert_eq!(why("/usr/local/bin/blob"), SkipWhy::Binary);
        assert_eq!(why("/usr/local/bin/huge"), SkipWhy::TooLarge);
        assert_eq!(why("/etc/cron.d/blocked"), SkipWhy::Refused);
    }

    #[test]
    fn sanoid_is_read_only_when_the_policy_names_it() {
        let Some(fx) = fixture("") else { return };
        let r = ref_scan(
            &fx.rt,
            fx.base.as_fd(),
            &params(vec![media()], vec![RefScope::Sanoid]),
        )
        .unwrap();
        assert!(r.matches.is_empty());
        assert_eq!(r.skipped[0].why, SkipWhy::NoSanoid);
        // With a section, its file is read beneath the base.
        let Some(fx) = fixture("sanoid:\n  config: \"/etc/sanoid/sanoid.conf\"\n") else {
            return;
        };
        let r = ref_scan(
            &fx.rt,
            fx.base.as_fd(),
            &params(vec![media()], vec![RefScope::Sanoid]),
        )
        .unwrap();
        assert_eq!(
            found(&r),
            vec![(RefScope::Sanoid, "/etc/sanoid/sanoid.conf", 1)]
        );
    }

    #[test]
    fn boundaries() {
        let p = media();
        for (line, hit) in [
            ("/srv/media", true),
            ("x=/srv/media/y", true),
            ("\"/srv/media\"", true),
            ("/srv/media:/data", true),
            ("/srv/media-tools", false),
            ("/srv/mediax", false),
            ("/mnt/srv/media", false),
            ("/srv/media.bak", false),
        ] {
            assert_eq!(names(line.as_bytes(), &p), hit, "{line}");
        }
        let a = Needle::Ipv4(Ipv4Needle::parse("10.0.0.5").unwrap());
        for (line, hit) in [
            ("10.0.0.5", true),
            ("Address=10.0.0.5/24", true),
            ("10.0.0.50", false),
            ("110.0.0.5", false),
            ("10.0.0.5.1", false),
        ] {
            assert_eq!(names(line.as_bytes(), &a), hit, "{line}");
        }
    }

    #[test]
    fn exec_targets_are_absolute_first_words() {
        for (line, want) in [
            ("ExecStart=/usr/bin/x --y", Some("/usr/bin/x")),
            ("ExecStartPre=-+/bin/a", Some("/bin/a")),
            ("  ExecStop = @/bin/b c", Some("/bin/b")),
            ("EnvironmentFile=-/etc/default/x", Some("/etc/default/x")),
            ("ExecStart=relative", None),
            ("ExecStart=/a/../b", None),
            ("Environment=A=/x", None),
            ("WorkingDirectory=/srv", None),
        ] {
            assert_eq!(exec_target(line.as_bytes()).as_deref(), want, "{line}");
        }
    }

    #[test]
    fn needles_and_scopes_are_validated() {
        assert!(NeedlePath::parse("/srv").is_err());
        assert!(NeedlePath::parse("/srv/../x").is_err());
        assert!(NeedlePath::parse("/srv/x/").is_err());
        assert!(NeedlePath::parse("/srv/x").is_ok());
        for bad in [
            "10.0.0",
            "10.0.0.05",
            "10.0.0.5/33",
            "10.0.0.5/08",
            "a.b.c.d",
            " 10.0.0.5",
        ] {
            assert!(Ipv4Needle::parse(bad).is_err(), "{bad}");
        }
        assert!(Ipv4Needle::parse("10.0.0.0/24").is_ok());
        assert!(Needles::new(vec![]).is_err());
        assert!(Needles::new(vec![media(), media()]).is_err());
        assert!(
            Needles::new(
                (0..17)
                    .map(|i| Needle::Path(NeedlePath::parse(&format!("/srv/x{i}")).unwrap()))
                    .collect()
            )
            .is_err()
        );
        assert!(Scopes::new(vec![RefScope::Cron, RefScope::Cron]).is_err());
        let wire: Result<RefScanParams, _> = serde_json::from_value(serde_json::json!({
            "needles": [{"path": "/srv/media"}, {"ipv4": "10.0.0.5"}],
            "scopes": ["cron"],
            "role": "admin",
        }));
        assert!(wire.is_ok(), "{wire:?}");
        let wire: Result<RefScanParams, _> = serde_json::from_value(serde_json::json!({
            "needles": [{"regex": ".*"}],
            "scopes": ["cron"],
            "role": "admin",
        }));
        assert!(wire.is_err());
        let wire: Result<RefScanParams, _> = serde_json::from_value(serde_json::json!({
            "needles": [{"path": "/srv/media"}],
            "scopes": ["/etc"],
            "role": "admin",
        }));
        assert!(wire.is_err());
    }
}
