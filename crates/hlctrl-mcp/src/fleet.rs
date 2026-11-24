//! The fleet's storage capabilities as the server last read them from the
//! inventory: what decides whether a dataset, snapshot or sanoid tool is
//! served at all ([`crate::ops::ToolOps::fs_need`]).
//!
//! Computed when the server starts and again after every config-repo pull
//! ([`crate::propagate::Propagator`]); a change is announced to every
//! open grant subscription as `notifications/tools/list_changed`. Until an
//! inventory has been read, and whenever one fails to load, every capability
//! counts as present: a tool is never hidden on a guess, and a call on a node
//! that lacks the capability still answers `unsupported`.

use std::path::Path;
use std::sync::{Arc, RwLock};

use hlctrl_core::fs::capability::{Capability, FleetCaps};
use hlctrl_core::inventory::Inventory;
use tracing::warn;

/// The live [`FleetCaps`]. Cheap to clone; every clone shares one value.
#[derive(Clone)]
pub struct LiveFleet {
    caps: Arc<RwLock<FleetCaps>>,
}

impl Default for LiveFleet {
    /// Every capability, until an inventory is read.
    fn default() -> Self {
        Self::new(FleetCaps::all())
    }
}

impl LiveFleet {
    pub fn new(caps: FleetCaps) -> Self {
        Self {
            caps: Arc::new(RwLock::new(caps)),
        }
    }

    /// Whether some enabled node serves `capability`.
    pub fn has(&self, capability: Capability) -> bool {
        self.caps
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .has(capability)
    }

    /// Replace the capabilities; whether they changed.
    pub fn set(&self, caps: FleetCaps) -> bool {
        let mut cur = self
            .caps
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *cur == caps {
            false
        } else {
            *cur = caps;
            true
        }
    }

    /// [`Self::set`] from `inv`.
    pub fn set_from(&self, inv: &Inventory) -> bool {
        self.set(FleetCaps::from_inventory(inv))
    }

    /// [`Self::set_from`] the inventory at `path`; one that does not load
    /// leaves the capabilities as they are (logged), so a broken push hides
    /// nothing.
    pub fn refresh(&self, path: &Path) -> bool {
        match Inventory::load(path) {
            Ok(inv) => self.set_from(&inv),
            Err(e) => {
                warn!(error = %e, "fleet capabilities kept: the inventory does not load");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_starts_with_everything_and_reports_a_change_once() {
        let fleet = LiveFleet::default();
        assert!(fleet.has(Capability::Datasets));
        let directory =
            Inventory::from_str("nodes:\n  host-a:\n    ssh_host: host-a\n    ssh_user: u\n")
                .unwrap();
        assert!(fleet.set_from(&directory));
        assert!(!fleet.has(Capability::Datasets));
        assert!(!fleet.set_from(&directory), "unchanged");
    }

    #[test]
    fn an_inventory_that_does_not_load_changes_nothing() {
        let fleet = LiveFleet::new(FleetCaps::default());
        assert!(!fleet.refresh(Path::new("/nonexistent/nodes.yaml")));
        assert!(!fleet.has(Capability::StorageReport));
    }
}
