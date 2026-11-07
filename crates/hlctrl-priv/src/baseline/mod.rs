//! A compose project's out-of-scope items: what the compose judge names
//! when a rendered project reaches outside its own directory, networks and
//! volumes ([`item::Item`]), which of them are elevated
//! ([`item::elevated`]), and the project's baseline ([`Baseline`]).

pub mod item;

use item::Item;

/// The out-of-scope items an admin established for a project: what a
/// tenant may keep without its allowance naming it (the ratchet).
///
/// No baseline is recorded yet, so this one is always empty and admits
/// nothing: a tenant's out-of-scope items are admitted only by its
/// allowance. Admin runs do not consult it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Baseline {
    _recorded: (),
}

impl Baseline {
    /// The baseline of a project that has none recorded.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Whether the baseline holds `item` for `service` (`None`: a project
    /// item). Always `false` for an empty baseline.
    pub fn admits(&self, _service: Option<&str>, _item: &Item) -> bool {
        false
    }
}
