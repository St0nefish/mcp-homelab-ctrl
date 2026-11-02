//! The `sanoid.*` ops' pieces that are not the handlers (§11.12):
//!
//! - [`conf`] — reading `sanoid.conf`, the effective policy of a dataset, and
//!   the section edits, as pure functions over text.
//! - [`check`] — validating a candidate file with `sanoid` itself, in a
//!   private scratch directory.

pub mod check;
pub mod conf;
