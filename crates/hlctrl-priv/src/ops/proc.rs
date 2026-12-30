//! The `proc.*` and `nfsd.*` op handlers (§11.8). They read the host's
//! mount table and `/proc/fs/nfsd`, which is why the helper runs in the host
//! mount namespace (§3.3).

use std::collections::BTreeSet;
use std::os::fd::AsFd;
use std::sync::Arc;

use super::caller::Caller;
use super::zfs::{ZfsEnv, conflict, dataset_check, dataset_check_for, readable};
use super::{helper_error, schema};
use crate::guard::Operation;
use crate::lock::KeySet;
use crate::path::DatasetName;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::ops::LockMode;
use crate::proto::zfs_ops::{
    DatasetParams, FsTypeFilter, MountHoldersParams, MountHoldersResult, MountRow, NFSD_DEVS_MAX,
    NfsClientHeld, NfsdClients, NfsdClientsParams, NfsdClientsResult, NfsdUnlockFilesystem,
    ProcMountHolders, ProcMounts, ProcMountsParams, ProcMountsResult, UnlockResult,
};
use crate::server::{CallContext, Dispatcher};
use crate::zfs::OutputError;
use crate::zfs::holders::{self, OnRefusal};
use crate::zfs::mount_unit::UnitDirs;
use crate::zfs::mountinfo::{DevId, MountEntry, covered_flags};
use crate::zfs::nfsd::{self, parse_info, parse_state_row};
use crate::zfs::procfs::{LineBuf, LinesError, ProcRoot};
use crate::zfs::topology::{host_table, mount_props, tree};

/// `/proc/fs/nfsd/clients`, relative to `/proc`.
const CLIENTS: &str = "fs/nfsd/clients";
/// `/proc/fs/nfsd/unlock_filesystem`, relative to `/proc`.
const UNLOCK: &str = "fs/nfsd/unlock_filesystem";
/// The most client directories read.
const CLIENTS_MAX: usize = 4096;
/// The most bytes of one client's `info`.
const INFO_MAX: usize = 64 * 1024;
/// The most bytes of one row of a client's `states` (its line ending
/// excluded). The file as a whole has no bound: a client can hold hundreds of
/// thousands of delegations. A row is bounded by its free text — a path
/// (`PATH_MAX`, 4096) and an owner the kernel prints escaped (up to 1024
/// bytes, four characters each) — so 64 KiB is never reached by a real row.
const STATE_ROW_MAX: usize = 64 * 1024;

/// Register every `proc.*` and `nfsd.*` op with the production
/// environment.
pub fn register(d: &mut Dispatcher, rt: &Arc<super::Runtime>) {
    register_with(d, &Arc::new(ZfsEnv::system(rt.clone())));
}

/// Register every `proc.*` and `nfsd.*` op with `env`.
pub fn register_with(d: &mut Dispatcher, env: &Arc<ZfsEnv>) {
    macro_rules! reg {
        ($op:ty, $f:expr) => {{
            let e = env.clone();
            d.register::<$op, _>(move |ctx, p| $f(&e, ctx, p));
        }};
    }
    reg!(ProcMounts, mounts);
    // `proc.mount_holders` and `nfsd.unlock_filesystem` carry a `role`, but
    // no rule of theirs differs by role (H5.17 keeps the feature probe for
    // every caller): both are judged by the dataset policy and the destroy
    // session alone.
    reg!(ProcMountHolders, mount_holders);
    reg!(NfsdClients, clients);
    reg!(NfsdUnlockFilesystem, unlock_filesystem);
}

fn mounts(
    env: &ZfsEnv,
    _ctx: &mut CallContext<'_>,
    p: ProcMountsParams,
) -> Result<ProcMountsResult, HelperError> {
    let table = host_table(&env.proc()?)?;
    let covered = covered_flags(&table);
    let mut hidden = 0;
    let mut out = Vec::new();
    // Opened on the first row that can have a unit.
    let mut units: Option<UnitDirs> = None;
    for (m, covered) in table.into_iter().zip(covered) {
        let keep = match p.fs_type {
            FsTypeFilter::Any => true,
            FsTypeFilter::Zfs => m.fs_type == "zfs",
            FsTypeFilter::Btrfs => m.fs_type == "btrfs",
        };
        if !keep {
            continue;
        }
        if m.fs_type == "zfs" {
            let ds = m.source.text.split('@').next().unwrap_or_default();
            if DatasetName::parse(ds).is_ok_and(|d| !readable(&env.rt, &d)) {
                hidden += 1;
                continue;
            }
        }
        // A lossily decoded name cannot be the path a unit was derived from.
        let unit = if m.mount_point.exact {
            // Best effort: a host root that does not open is no units.
            units
                .get_or_insert_with(|| match env.rt.roots.host() {
                    Ok(host) => UnitDirs::open(host.fd.as_fd(), &env.unit_dirs),
                    Err(_) => UnitDirs::none(),
                })
                .of(&m.mount_point.text)
        } else {
            None
        };
        out.push(MountRow {
            mount_id: m.mount_id,
            dev: m.dev.to_string(),
            root: m.root.text,
            mount_point: m.mount_point.text,
            fs_type: m.fs_type,
            source: m.source.text,
            covered,
            unit,
        });
    }
    Ok(ProcMountsResult {
        mounts: out,
        hidden,
    })
}

fn mount_holders(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: MountHoldersParams,
) -> Result<MountHoldersResult, HelperError> {
    let d = p.dataset.name();
    dataset_check(&env.rt, d, Operation::Read)?;
    // SH on the dataset, or the session's key when it holds one.
    let _scope = env
        .rt
        .locker
        .scope(ctx, &KeySet::dataset(d, LockMode::Sh))?;
    // The overlay anchors that outlive an unmount: where each dataset of the
    // tree would be mounted.
    let zfs = env.zfs();
    let anchors: Vec<String> = mount_props(&zfs, &tree(&zfs, d)?)?
        .into_values()
        .filter(|p| p.canmount != "off" && p.mountpoint.starts_with('/'))
        .map(|p| p.mountpoint)
        .collect();
    let containers = env.containers.containers()?;
    let proc = env.proc()?;
    let on_refusal = if p.report_uninspected {
        OnRefusal::Report
    } else {
        OnRefusal::Fail
    };
    holders::scan(&proc, d, &anchors, containers.as_deref(), on_refusal).map_err(super::scan_error)
}

/// One client directory: how many of its states are on `devs`, with its
/// `clientid`; `None` when the client went away while it was being read (it
/// then holds no state).
///
/// `states` is read a row at a time and every row is parsed, whatever its
/// device: a row that does not decode fails the whole reading, so a state on
/// `devs` is never missed by being skipped. The rows are read through
/// `bufs`, which a scan shares across its clients.
fn read_client(
    proc: &ProcRoot,
    id: u64,
    devs: &BTreeSet<DevId>,
    bufs: &mut LineBuf,
) -> Result<Option<NfsClientHeld>, HelperError> {
    let at = |e| helper_error(e, "/proc/fs/nfsd/clients");
    let Some(info) = proc
        .read(&format!("{CLIENTS}/{id}/info"), INFO_MAX)
        .map_err(at)?
    else {
        return Ok(None);
    };
    let mut held: u64 = 0;
    let states = format!("{CLIENTS}/{id}/states");
    let read = proc.read_lines(&states, STATE_ROW_MAX, bufs, |row| {
        if let Some(dev) = parse_state_row(row)?.and_then(|s| s.dev)
            && devs.contains(&dev)
        {
            held += 1;
        }
        Ok::<(), OutputError>(())
    });
    match read {
        Ok(Some(())) => {}
        Ok(None) => return Ok(None),
        Err(LinesError::Fs(e)) => return Err(at(e)),
        Err(LinesError::Line(e)) => return Err(e.into()),
    }
    Ok(Some(NfsClientHeld {
        id,
        clientid: parse_info(&info)?.clientid,
        held,
    }))
}

/// Every client, by id, with how much it holds on `devs`; `None` when
/// nfsd's client table does not exist.
fn scan_clients(
    proc: &ProcRoot,
    devs: &BTreeSet<DevId>,
) -> Result<Option<Vec<NfsClientHeld>>, HelperError> {
    let Some(entries) = proc
        .list(CLIENTS, CLIENTS_MAX)
        .map_err(|e| helper_error(e, "/proc/fs/nfsd/clients"))?
    else {
        return Ok(None);
    };
    if entries.more {
        return Err(HelperError::internal(format!(
            "nfsd has more than {CLIENTS_MAX} clients; refusing a partial reading"
        )));
    }
    let mut ids: Vec<u64> = entries
        .entries
        .iter()
        .filter_map(|e| e.name.as_ref().ok())
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|n| n.parse().ok())
        .collect();
    ids.sort_unstable();
    let mut out = Vec::new();
    let mut bufs = LineBuf::new();
    for id in ids {
        if let Some(c) = read_client(proc, id, devs, &mut bufs)? {
            out.push(c);
        }
    }
    Ok(Some(out))
}

fn clients(
    env: &ZfsEnv,
    _ctx: &mut CallContext<'_>,
    p: NfsdClientsParams,
) -> Result<NfsdClientsResult, HelperError> {
    if p.devs.is_empty() || p.devs.len() > NFSD_DEVS_MAX {
        return Err(schema(
            "devs",
            format!("{} devices; 1..={NFSD_DEVS_MAX} are allowed", p.devs.len()),
        ));
    }
    let devs: BTreeSet<DevId> = p
        .devs
        .iter()
        .map(|d| DevId {
            major: d.major(),
            minor: d.minor(),
        })
        .collect();
    Ok(match scan_clients(&env.proc()?, &devs)? {
        None => NfsdClientsResult {
            available: false,
            clients: Vec::new(),
        },
        Some(clients) => NfsdClientsResult {
            available: true,
            clients: clients.into_iter().filter(|c| c.held > 0).collect(),
        },
    })
}

fn unavailable(feature: &str, message: &str) -> HelperError {
    HelperError::new(ErrorKind::Unavailable, message).with("feature", feature)
}

/// Unlock NFS state on every mounted dataset of the tree rooted at `d`
/// (§11.11 step 5). A destroy-session op: the session must hold the whole
/// tree's destroy keys.
fn unlock_filesystem(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: DatasetParams,
) -> Result<UnlockResult, HelperError> {
    let d = p.dataset.name();
    dataset_check_for(&env.rt, d, Operation::Destroy, &Caller::of(&p.role))?;
    let proc = env.proc()?;
    crate::lock::Locker::session_only_destroy(ctx, &super::zfs::topology(env, &proc), d)?;
    if proc
        .stat(UNLOCK)
        .map_err(|e| helper_error(e, "/proc/fs/nfsd/unlock_filesystem"))?
        .is_none()
    {
        return Err(unavailable(
            "nfsd_unlock",
            "/proc/fs/nfsd/unlock_filesystem does not exist on this node",
        ));
    }
    let table = host_table(&proc)?;
    let covered = covered_flags(&table);
    let paths = unlock_paths(&table, &covered, &d.to_string())?;
    for path in &paths {
        proc.write(UNLOCK, &nfsd::unlock_line(path))
            .map_err(|e| helper_error(e, "/proc/fs/nfsd/unlock_filesystem"))?
            .ok_or_else(|| unavailable("nfsd_unlock", "unlock_filesystem disappeared"))?;
    }
    Ok(UnlockResult { unlocked: paths })
}

/// One uncovered, exactly-named mount point per mounted dataset of the
/// tree rooted at `root` (snapshot automounts excluded), in mount-table
/// order. A dataset whose every mount is covered is `conflict` (`covered`)
/// before anything is written: the kernel resolves the path it is given,
/// and a covered mount point reaches whatever covers it.
fn unlock_paths(
    table: &[MountEntry],
    covered: &[bool],
    root: &str,
) -> Result<Vec<String>, HelperError> {
    let mut datasets: Vec<&str> = Vec::new();
    for m in table {
        if m.is_zfs_within(root)
            && !m.source.text.contains('@')
            && !datasets.contains(&m.source.text.as_str())
        {
            datasets.push(&m.source.text);
        }
    }
    let mut seen = BTreeSet::new();
    let mut paths = Vec::new();
    for ds in datasets {
        let usable = table
            .iter()
            .enumerate()
            .find(|(i, m)| m.is_zfs_of(ds) && !covered[*i] && m.mount_point.exact);
        let Some((_, m)) = usable else {
            return Err(conflict(
                "covered",
                format!("every mount of {ds} is covered by another mount; none can be unlocked"),
            )
            .with("dataset", ds.to_string()));
        };
        if seen.insert(m.dev) {
            paths.push(m.mount_point.text.clone());
        }
    }
    Ok(paths)
}
