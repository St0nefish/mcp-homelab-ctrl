//! Project-name resolution (§10.1), as the file and secret ops see it.
//!
//! The trait is the seam; the implementation is the compose enumeration
//! (`compose::project::ComposeProjectResolver`): a `ProjectName` resolves
//! only to a directory directly inside a `projects = true` root that a
//! compose-file probe or a running container's labels name.

use crate::fsops::resolve::Roots;
use crate::proto::error::HelperError;
use crate::proto::types::{PathRef, ProjectName, RelPath};

/// The compose file names a project directory is recognised by, in
/// precedence order (`crates/hlctrl-compose/src/discovery.rs`).
pub const COMPOSE_FILENAMES: &[&str] = &[
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
];

/// Resolves a project name to its directory.
pub trait ProjectResolver: Send + Sync {
    /// The project's directory as a `PathRef`, or `not_found`.
    fn resolve(&self, roots: &Roots, name: &ProjectName) -> Result<PathRef, HelperError>;

    /// [`Self::resolve`], and the directories of its ancestor projects beneath
    /// the same root ([`crate::compose::project::ancestors`]): whose
    /// `secrets/` directories a project's scrub set reads besides its own.
    fn resolve_ancestors(
        &self,
        roots: &Roots,
        name: &ProjectName,
    ) -> Result<(PathRef, Vec<RelPath>), HelperError>;
}
