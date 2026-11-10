//! A compose project's out-of-scope items and its baseline ratchet.
//!
//! - [`item::Item`]: what the compose judge names when a rendered project
//!   reaches outside its own directory, networks and volumes, and
//!   [`item::elevated`], which of them are root equivalent on the host.
//! - [`Record`]: a project's baseline as the helper keeps it on the node
//!   ([`store`]): the out-of-scope items an admin established, per service
//!   and per project.
//! - [`Baseline`]: the items a tenant's run may keep without its allowance
//!   naming them, as the tenant decider reads them.
//!
//! # The ratchet
//!
//! - An admin run that judges a project replaces the record with its render's
//!   items ([`admin_record`]); a service the render does not hold keeps its
//!   entry while the project still defines it (a service behind a profile the
//!   run did not enable).
//! - A tenant run intersects the record with its render, per service and per
//!   project ([`narrow`]): an item the render no longer holds is dropped, and
//!   a writable bind or volume the render mounts read-only is kept read-only.
//!   The result only ever narrows; it is written back when it changed, and the
//!   run is decided with it. A service the project no longer defines (one
//!   renamed) loses its entry.
//! - An elevated item is pinned by the service's definition (R2), for a
//!   tenant: it is kept only while the service's [`definition_digest`] is
//!   the one recorded and the service builds no image (by a `build` section,
//!   or by running an image another service of the project builds), unless
//!   the tenant's allowance names the item itself. The tenant never changes
//!   the recorded digest. The digest ignores the image's tag and digest, and
//!   nothing checks the image's content: a new image under the same tag keeps
//!   the items. An admin's report reads the record without the pin
//!   ([`admin_baseline`]).
//! - With no record, a tenant's run seeds one from the project's running
//!   containers ([`seed`], [`seed_record`]), then intersects it as above.
//!   Seeding sees only what containers show: no project item and no unknown
//!   key is seeded (R7), and no elevated item is kept: those come only from
//!   an admin run or `compose.baseline_add`.

//!
//! # Features
//!
//! [`item`] is the wire vocabulary of the compose ops (`proto` names its
//! types), so it is built without the `server` feature. The record, the
//! ratchet, the seed and the store run only in the helper and are built with
//! `server`.

pub mod item;

#[cfg(feature = "server")]
mod record;
#[cfg(feature = "server")]
pub mod seed;
#[cfg(feature = "server")]
pub mod store;

#[cfg(feature = "server")]
pub use record::*;
