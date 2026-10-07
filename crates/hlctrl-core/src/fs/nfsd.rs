//! NFSv4 server state: which clients hold opens, locks or delegations on a
//! dataset.
//!
//! A client holding NFSv4 state (a read delegation is the common case) on a
//! file inside a dataset keeps that dataset's superblock busy: `zfs unmount`
//! fails, and `zfs destroy -r` fails part-way through, after it has already
//! destroyed snapshots. The dataset-destroy preflight therefore lists every
//! client holding state on the dataset's device, together with everything
//! *else* that client holds, because the remedy of last resort — expiring the
//! client (`nfsd.expire_client`) — drops all of the client's state on this
//! server, not just the part on this dataset.
//!
//! The narrower remedy is `nfsd.unlock_filesystem`: it releases the state nfsd
//! holds on that one filesystem, every client's, and nothing else. Not every
//! node's nfsd offers it (the helper answers `unavailable`), and the destroy
//! treats its absence as "not available here", not as a failure. On charlie
//! (Ubuntu 24.04, kernel 7.0.0-34-generic, NFSv4.2 client) the unlock
//! released a read delegation only after the dataset had been unshared; while
//! it was still exported it alone did not. Whether another kernel's unlock
//! releases NFSv4 state or only NLM locks is not checked here; the destroy
//! re-reads the client table afterwards and only that decides.
//!
//! The client table is read by the node helper (`nfsd.clients`), which parses
//! `/proc/fs/nfsd/clients/<id>/{info,states}` and reports each state's device
//! as decimal `major:minor`, the form `proc.mounts` uses. This module holds
//! the controller's view of that answer and the one decision made on it:
//! which clients hold state on a set of devices ([`holds_on`]).

use std::fmt;

use serde::Serialize;

use hlctrl_priv::proto::zfs_ops::NfsdClientsResult;

use crate::fs::error::FsError;
use crate::fs::mountinfo::DevId;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// An nfsd client id — the numeric directory name under
/// `/proc/fs/nfsd/clients`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct NfsClientId(u64);

impl NfsClientId {
    /// Parse a client directory name.
    ///
    /// # Errors
    /// [`FsError::Parse`] unless `s` is a non-empty run of ASCII digits.
    pub fn parse(s: &str) -> Result<Self, FsError> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(FsError::Parse(format!("invalid nfsd client id {s:?}")));
        }
        s.parse::<u64>()
            .map(Self)
            .map_err(|e| FsError::Parse(format!("invalid nfsd client id {s:?}: {e}")))
    }

    /// The id as the helper takes it.
    pub fn get(self) -> u64 {
        self.0
    }
}

impl From<u64> for NfsClientId {
    fn from(v: u64) -> Self {
        Self(v)
    }
}

impl fmt::Display for NfsClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// One state a client holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NfsState {
    /// `open`, `lock`, `deleg`, `layout`, …; `None` when the row named none.
    pub kind: Option<String>,
    /// The superblock's device; `None` when the row named none, in which
    /// case the state cannot be attributed to a dataset.
    pub dev: Option<DevId>,
}

/// One client found by a scan, with all of its state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NfsClient {
    pub id: NfsClientId,
    /// nfsd's own `clientid` for the record (`0x…`).
    pub clientid: Option<String>,
    pub name: Option<String>,
    pub address: Option<String>,
    pub states: Vec<NfsState>,
}

/// The result of reading nfsd's client table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NfsScan {
    /// `false` when `/proc/fs/nfsd/clients` does not exist — nfsd is not
    /// running (or its filesystem is not mounted), so no client can hold
    /// state on anything.
    pub available: bool,
    pub clients: Vec<NfsClient>,
}

impl NfsScan {
    /// The controller's view of an `nfsd.clients` answer.
    ///
    /// # Errors
    /// [`FsError::Parse`] for a state device that is not decimal
    /// `major:minor`: a state that cannot be attributed would be a delegation
    /// the preflight does not report, and the destroy would then fail after
    /// destroying snapshots.
    pub fn from_result(r: NfsdClientsResult) -> Result<Self, FsError> {
        let clients = r
            .clients
            .into_iter()
            .map(|c| {
                let states = c
                    .states
                    .into_iter()
                    .map(|s| {
                        Ok(NfsState {
                            kind: s.kind,
                            dev: s.dev.as_deref().map(DevId::parse_decimal).transpose()?,
                        })
                    })
                    .collect::<Result<_, FsError>>()?;
                Ok(NfsClient {
                    id: NfsClientId(c.id),
                    clientid: c.clientid,
                    name: c.name,
                    address: c.address,
                    states,
                })
            })
            .collect::<Result<_, FsError>>()?;
        Ok(Self {
            available: r.available,
            clients,
        })
    }
}

/// A client holding state on the dataset being examined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NfsClientHold {
    pub client_id: NfsClientId,
    /// The `clientid` from the client's `info` (`0x…`): nfsd's own id for the
    /// client record, unique to it within the server's boot. Together with
    /// `name` and `address` it tells whether a directory id that is seen again
    /// still belongs to the same client — nfsd reuses directory ids.
    pub clientid: Option<String>,
    pub name: Option<String>,
    pub address: Option<String>,
    /// The state this client holds on the dataset's devices.
    pub held: Vec<NfsState>,
    /// Everything else the client holds on this server — what an expiry
    /// would also drop.
    pub other: Vec<NfsState>,
}

/// The clients holding state on any of `devs`, each with its state split
/// into what is on them and everything else.
pub fn holds_on(clients: &[NfsClient], devs: &[DevId]) -> Vec<NfsClientHold> {
    let on_devs = |s: &NfsState| s.dev.is_some_and(|d| devs.contains(&d));
    clients
        .iter()
        // Most clients hold nothing here: no state of theirs is copied.
        .filter(|c| c.states.iter().any(on_devs))
        .map(|c| {
            let (held, other) = c.states.iter().cloned().partition(on_devs);
            NfsClientHold {
                client_id: c.id,
                clientid: c.clientid.clone(),
                name: c.name.clone(),
                address: c.address.clone(),
                held,
                other,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use hlctrl_priv::proto::zfs_ops::{NfsClient as WireClient, NfsState as WireState};

    use super::*;

    fn state(kind: &str, dev: Option<&str>) -> WireState {
        WireState {
            dev: dev.map(str::to_string),
            kind: Some(kind.to_string()),
        }
    }

    fn wire() -> NfsdClientsResult {
        NfsdClientsResult {
            available: true,
            clients: vec![
                WireClient {
                    id: 5,
                    clientid: Some("0xaa".into()),
                    name: Some("Linux NFSv4.2 desk".into()),
                    address: Some("10.0.0.5:0".into()),
                    states: vec![
                        state("deleg", Some("0:217")),
                        state("open", Some("0:99")),
                        state("deleg", None),
                    ],
                },
                WireClient {
                    id: 7,
                    clientid: None,
                    name: None,
                    address: None,
                    states: vec![state("open", Some("0:99"))],
                },
            ],
        }
    }

    const D217: DevId = DevId {
        major: 0,
        minor: 217,
    };

    #[test]
    fn the_helper_answer_maps_devices_to_dev_ids() {
        let scan = NfsScan::from_result(wire()).unwrap();
        assert!(scan.available);
        assert_eq!(scan.clients.len(), 2);
        assert_eq!(scan.clients[0].id, NfsClientId::from(5));
        assert_eq!(scan.clients[0].states[0].dev, Some(D217));
        assert_eq!(scan.clients[0].states[2].dev, None);
    }

    #[test]
    fn an_unparseable_device_fails_the_scan_rather_than_dropping_the_state() {
        let mut w = wire();
        w.clients[0].states[0].dev = Some("00:d9".into());
        assert!(matches!(NfsScan::from_result(w), Err(FsError::Parse(_))));
    }

    #[test]
    fn holds_on_splits_a_clients_state_into_held_and_other() {
        let scan = NfsScan::from_result(wire()).unwrap();
        let holds = holds_on(&scan.clients, &[D217]);
        assert_eq!(holds.len(), 1, "client 7 holds nothing on 0:217");
        let h = &holds[0];
        assert_eq!(h.client_id, NfsClientId::from(5));
        assert_eq!(h.clientid.as_deref(), Some("0xaa"));
        assert_eq!(h.held.len(), 1);
        assert_eq!(h.held[0].kind.as_deref(), Some("deleg"));
        // A state without a device is never attributed to the dataset, but
        // an expiry would drop it too.
        assert_eq!(h.other.len(), 2);
        assert!(holds_on(&scan.clients, &[]).is_empty());
    }

    #[test]
    fn client_id_is_digits_only() {
        assert_eq!(NfsClientId::parse("17").unwrap(), NfsClientId::from(17));
        for bad in ["", "-1", "1a", " 1", "1/../2"] {
            assert!(NfsClientId::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(NfsClientId::from(17).get(), 17);
        assert_eq!(serde_json::to_value(NfsClientId::from(17)).unwrap(), 17);
    }
}
