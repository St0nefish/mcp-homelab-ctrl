//! One definition of what a line ending is, used by the transport and by every
//! parser above it.
//!
//! The definition lives in [`hlctrl_priv::line`], shared with the node helper
//! so the controller and the helper split lines by the same rule; this module
//! re-exports it at its established path. The contract, and why it is the
//! minimum, are documented there.

pub use hlctrl_priv::line::*;
