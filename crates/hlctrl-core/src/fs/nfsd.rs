//! NFSv4 server state on a dataset's devices.
//!
//! A client holding NFSv4 state (a read delegation is the common case) on a
//! file inside a dataset keeps that dataset's superblock busy: `zfs unmount`
//! fails, and `zfs destroy -r` fails part-way through, after it has already
//! destroyed snapshots. The dataset destroy therefore releases that state
//! itself before it unmounts anything: it withdraws the hierarchy's exports
//! and writes nfsd's `unlock_filesystem`, which releases the state nfsd holds
//! on one filesystem, every client's, and nothing else. Not every node's nfsd
//! offers it (the helper answers `unavailable`). On charlie (Ubuntu 24.04,
//! kernel 7.0.0-34-generic, NFSv4.2 client) the unlock released a read
//! delegation only after the dataset had been unshared; while it was still
//! exported it alone did not. Whether another kernel's unlock releases NFSv4
//! state or only NLM locks is not checked here; the destroy re-reads the
//! client table afterwards and only that decides.
//!
//! The client table is read by the node helper (`nfsd.clients`), which takes
//! the devices to count state on (decimal `major:minor`, the form
//! `proc.mounts` uses), reads every client's `states` a row at a time, and
//! answers with a count per client holding any. Nothing about a client — its
//! name, its address, what else it holds — reaches the controller: the only
//! decision made on the answer is whether any state is left ([`NfsHeld`]).

use std::collections::BTreeSet;

use hlctrl_priv::proto::zfs_ops::{DevNumber, NfsdClientsParams, NfsdClientsResult};

use crate::fs::mountinfo::DevId;

/// How much NFSv4 state nfsd holds on a set of devices.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NfsHeld {
    /// `false` when `/proc/fs/nfsd/clients` does not exist — nfsd is not
    /// running (or its filesystem is not mounted), so no client can hold
    /// state on anything.
    pub available: bool,
    /// How many clients hold state on the devices.
    pub clients: usize,
    /// How many states they hold there, together.
    pub states: u64,
}

impl NfsHeld {
    /// The controller's view of the `nfsd.clients` answers for the parts of
    /// one set of devices: a client counted in several answers is one client.
    pub fn from_results<'a>(results: impl IntoIterator<Item = &'a NfsdClientsResult>) -> Self {
        let mut ids = BTreeSet::new();
        let mut out = Self::default();
        for r in results {
            out.available |= r.available;
            for c in r.clients.iter().filter(|c| c.held > 0) {
                ids.insert(c.id);
                out.states = out.states.saturating_add(c.held);
            }
        }
        out.clients = ids.len();
        out
    }

    /// Whether any state is held on the devices.
    pub fn any(&self) -> bool {
        self.states > 0
    }
}

/// The `nfsd.clients` request counting state on `devs`.
pub fn clients_params(devs: &[DevId]) -> NfsdClientsParams {
    NfsdClientsParams {
        devs: devs
            .iter()
            .map(|d| DevNumber::new(d.major, d.minor))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use hlctrl_priv::proto::zfs_ops::NfsClientHeld;

    use super::*;

    fn client(id: u64, held: u64) -> NfsClientHeld {
        NfsClientHeld {
            id,
            clientid: Some(format!("0x{id:x}")),
            held,
        }
    }

    #[test]
    fn the_helper_answers_are_reduced_to_counts() {
        let a = NfsdClientsResult {
            available: true,
            clients: vec![client(5, 3), client(7, 1)],
        };
        // A second answer, for more devices: client 5 again, and a new one.
        let b = NfsdClientsResult {
            available: true,
            clients: vec![client(5, 2), client(9, 1)],
        };
        let held = NfsHeld::from_results([&a, &b]);
        assert_eq!(
            held,
            NfsHeld {
                available: true,
                clients: 3,
                states: 7
            }
        );
        assert!(held.any());
        let none = NfsHeld::from_results([&NfsdClientsResult {
            available: false,
            clients: vec![],
        }]);
        assert!(!none.any());
        assert!(!none.available);
        assert_eq!(NfsHeld::from_results([]), NfsHeld::default());
    }

    #[test]
    fn the_request_names_the_devices_in_decimal() {
        let p = clients_params(&[DevId {
            major: 0,
            minor: 217,
        }]);
        assert_eq!(
            serde_json::to_value(&p).unwrap(),
            serde_json::json!({"devs": ["0:217"]})
        );
    }
}
