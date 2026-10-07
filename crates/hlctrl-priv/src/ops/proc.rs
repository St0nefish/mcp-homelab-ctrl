//! The `proc.*` and `nfsd.*` op handlers (§11.8). They read the host's
//! mount table and `/proc/fs/nfsd`, which is why the helper runs in the host
//! mount namespace (§3.3).

use std::collections::BTreeSet;
use std::sync::Arc;

use super::helper_error;
use super::zfs::{ZfsEnv, conflict, dataset_check, readable};
use crate::guard::Operation;
use crate::lock::KeySet;
use crate::path::DatasetName;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::ops::{LockMode, NoParams};
use crate::proto::zfs_ops::{
    DatasetParams, Empty, ExpireClientParams, FsTypeFilter, MountHoldersResult, MountRow,
    NfsClient, NfsState, NfsdClients, NfsdClientsResult, NfsdExpireClient, NfsdUnlockFilesystem,
    ProcMountHolders, ProcMounts, ProcMountsParams, ProcMountsResult, UnlockResult,
};
use crate::server::{CallContext, Dispatcher};
use crate::zfs::holders::{self, devices_within};
use crate::zfs::mountinfo::{MountEntry, covered_flags};
use crate::zfs::nfsd::{self, parse_info, parse_states};
use crate::zfs::procfs::ProcRoot;
use crate::zfs::topology::host_table;

/// `/proc/fs/nfsd/clients`, relative to `/proc`.
const CLIENTS: &str = "fs/nfsd/clients";
/// `/proc/fs/nfsd/unlock_filesystem`, relative to `/proc`.
const UNLOCK: &str = "fs/nfsd/unlock_filesystem";
/// The most client directories read.
const CLIENTS_MAX: usize = 4096;
/// The most bytes of one client's `info` or `states`.
const CLIENT_FILE_MAX: usize = 1024 * 1024;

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
    reg!(ProcMountHolders, mount_holders);
    reg!(NfsdClients, clients);
    reg!(NfsdUnlockFilesystem, unlock_filesystem);
    reg!(NfsdExpireClient, expire_client);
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
        out.push(MountRow {
            mount_id: m.mount_id,
            dev: m.dev.to_string(),
            root: m.root.text,
            mount_point: m.mount_point.text,
            fs_type: m.fs_type,
            source: m.source.text,
            covered,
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
    p: DatasetParams,
) -> Result<MountHoldersResult, HelperError> {
    let d = p.dataset.name();
    dataset_check(&env.rt, d, Operation::Read)?;
    // SH on the dataset, or the session's key when it holds one.
    let _scope = env
        .rt
        .locker
        .scope(ctx, &KeySet::dataset(d, LockMode::Sh))?;
    let containers = env.containers.containers()?;
    let proc = env.proc()?;
    holders::scan(&proc, d, containers.as_deref()).map_err(|e| match e {
        holders::ScanError::Fs(e) => helper_error(e, "/proc"),
        holders::ScanError::Output(e) => e.into(),
    })
}

/// One client directory, or `None` when the client went away while it was
/// being read (it then holds no state).
fn read_client(proc: &ProcRoot, id: u64) -> Result<Option<NfsClient>, HelperError> {
    let info = proc
        .read(&format!("{CLIENTS}/{id}/info"), CLIENT_FILE_MAX)
        .map_err(|e| helper_error(e, "/proc/fs/nfsd/clients"))?;
    let states = proc
        .read(&format!("{CLIENTS}/{id}/states"), CLIENT_FILE_MAX)
        .map_err(|e| helper_error(e, "/proc/fs/nfsd/clients"))?;
    let (Some(info), Some(states)) = (info, states) else {
        return Ok(None);
    };
    let info = parse_info(&info)?;
    let states = parse_states(&states)?;
    Ok(Some(NfsClient {
        id,
        clientid: info.clientid,
        name: info.name,
        address: info.address,
        states: states
            .into_iter()
            .map(|s| NfsState {
                dev: s.dev.map(|d| d.to_string()),
                kind: s.kind,
            })
            .collect(),
    }))
}

/// Every client, by id; `None` when nfsd's client table does not exist.
fn scan_clients(proc: &ProcRoot) -> Result<Option<Vec<NfsClient>>, HelperError> {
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
    for id in ids {
        if let Some(c) = read_client(proc, id)? {
            out.push(c);
        }
    }
    Ok(Some(out))
}

fn clients(
    env: &ZfsEnv,
    _ctx: &mut CallContext<'_>,
    _p: NoParams,
) -> Result<NfsdClientsResult, HelperError> {
    Ok(match scan_clients(&env.proc()?)? {
        None => NfsdClientsResult {
            available: false,
            clients: Vec::new(),
        },
        Some(clients) => NfsdClientsResult {
            available: true,
            clients,
        },
    })
}

fn unavailable(feature: &str, message: &str) -> HelperError {
    HelperError::new(ErrorKind::Unavailable, message).with("feature", feature)
}

/// A destroy-session op on `d`: the policy, then EX `D` held by the session.
fn session_dataset(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    d: &DatasetName,
) -> Result<(), HelperError> {
    dataset_check(&env.rt, d, Operation::Destroy)?;
    super::zfs::in_session(ctx, d)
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
    dataset_check(&env.rt, d, Operation::Destroy)?;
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

fn expire_client(
    env: &ZfsEnv,
    ctx: &mut CallContext<'_>,
    p: ExpireClientParams,
) -> Result<Empty, HelperError> {
    let d = p.dataset.name();
    session_dataset(env, ctx, d)?;
    let proc = env.proc()?;
    if proc
        .stat(CLIENTS)
        .map_err(|e| helper_error(e, "/proc/fs/nfsd/clients"))?
        .is_none()
    {
        return Err(unavailable("nfsd", "nfsd is not running on this node"));
    }
    let target = format!("nfsd client {}", p.client_id);
    let client = read_client(&proc, p.client_id)?.ok_or_else(|| {
        HelperError::new(ErrorKind::NotFound, format!("{target} does not exist"))
            .with("target", target.clone())
    })?;
    let devs = devices_within(&host_table(&proc)?, &d.to_string());
    let holds_here = client
        .states
        .iter()
        .filter_map(|s| s.dev.as_deref())
        .any(|dev| devs.iter().any(|d| d.to_string() == dev));
    if !holds_here {
        return Err(super::denied(
            "nfsd_client_scope",
            &target,
            format!("{target} holds no state on {d} or below it; it is not expired"),
        ));
    }
    proc.write(&format!("{CLIENTS}/{}/ctl", p.client_id), b"expire\n")
        .map_err(|e| helper_error(e, "/proc/fs/nfsd/clients"))?
        .ok_or_else(|| {
            HelperError::new(ErrorKind::NotFound, format!("{target} went away"))
                .with("target", target.clone())
        })?;
    Ok(Empty {})
}
