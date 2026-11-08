//! The one secret scrub over every tool output (§8.2), and `secret.scrub`
//! (§11.5).
//!
//! **The rule:** no op returns a secret value, for any role. The values a
//! call scrubs are built here, in one place, from what the helper knows is
//! secret:
//!
//! - the content of every file under a project's `secrets/` trees (whole, per
//!   line, and the value after `=` of a `*.env` line:
//!   `secret::secret_candidates`);
//! - the value of every assignment in a `secrets/` file that parses as
//!   dotenv, as compose reads it (`crate::env::assignment_values`): what
//!   compose interpolates from `secrets/.env`, an `include` `env_file` or a
//!   service's `env_file` held there;
//! - for an op on one container, its own values of the env names those files
//!   assign (and, for `docker.exec`, the names the controller adds).
//!
//! An op on a project uses that project's set ([`Secrets::project`]); an op
//! on a container, its compose project's, or the node-wide set when it has
//! none; a `file.read`, the set of the project directories the path lies in
//! ([`Secrets::path`]), or the node-wide set outside every project. The
//! node-wide set ([`Secrets::node`]) is every probed project's, at most
//! [`SCRUB_VALUES_MAX`] bytes. A set that cannot be established (an entry
//! directly in a `secrets` directory unreadable, the byte cap passed) is an
//! error: the op does not answer with output it could not scrub.
//!
//! `file.read` scrubs with the set's file-read view
//! ([`crate::exec::scrub::kept_for_file_read`]); every other output with the
//! whole set. The scrub is an exact, byte-level match: output a program
//! re-encodes (base64, hex, split, reversed) is not recognized. It narrows
//! what a careless read returns; the guarantee is that no op has a read path
//! for a value at all.

use std::collections::BTreeSet;
use std::sync::Arc;

use super::caller::Caller;
use super::secret::{SecretScan, scan_dir_secrets, scan_project_secrets};
use super::{Checked, Runtime, helper_error};
use crate::exec::scrub::{SCRUB_MIN_LEN, SCRUB_VALUES_MAX, SecretSet, kept_for_file_read};
use crate::fsops::resolve::RootFd;
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::fs_ops::{
    SECRET_SCRUB_BYTES_MAX, SECRET_SCRUB_LINES_MAX, SecretScrub, SecretScrubParams,
    SecretScrubResult,
};
use crate::proto::types::{ProjectName, RelPath};
use crate::server::Dispatcher;

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    let r = rt.clone();
    d.register::<SecretScrub, _>(move |_ctx, p| scrub_op(&r, &Caller::of(&p.role), p));
}

/// The values one call scrubs, and the env names its `secrets/` files assign
/// (`None` when they could not all be read).
#[derive(Debug, Default)]
pub(super) struct Secrets {
    values: Vec<Vec<u8>>,
    pub names: Option<BTreeSet<String>>,
}

impl Secrets {
    /// Nothing to scrub, and no names.
    pub fn empty() -> Self {
        Self {
            values: Vec::new(),
            names: Some(BTreeSet::new()),
        }
    }

    fn from_scan(scan: SecretScan) -> Result<Self, HelperError> {
        if let Some(e) = scan.values_error {
            return Err(e);
        }
        Ok(Self {
            values: scan.values,
            names: scan.names,
        })
    }

    fn merge(&mut self, other: Self) {
        self.values.extend(other.values);
        match (&mut self.names, other.names) {
            (Some(a), Some(b)) => a.extend(b),
            (names, _) => *names = None,
        }
    }

    /// `project`'s set. A project that does not resolve (outside every policy
    /// root) has no `secrets/` this helper manages: an empty set.
    ///
    /// # Errors
    ///
    /// As [`scan_project_secrets`], and its `values_error`.
    pub fn project(rt: &Runtime, project: &ProjectName) -> Result<Self, HelperError> {
        match scan_project_secrets(rt, project)? {
            Some(scan) => Self::from_scan(scan),
            None => Ok(Self::empty()),
        }
    }

    /// The node-wide set: every project probed in every projects root (from
    /// the filesystem, without docker), each one's `secrets/` trees.
    ///
    /// # Errors
    ///
    /// A root that cannot be probed, a project whose set cannot be
    /// established, or more than [`SCRUB_VALUES_MAX`] bytes of values.
    pub fn node(rt: &Runtime) -> Result<Self, HelperError> {
        let mut all = Self::empty();
        for root in rt.roots.iter().filter(|r| r.projects) {
            for p in crate::compose::project::probe(root)?.projects {
                all.merge(Self::dir(root, &p.rel)?);
            }
        }
        all.check_cap()?;
        Ok(all)
    }

    /// The set for a path a file op checked: in a projects root, the
    /// `secrets/` trees of every directory from the top-level one down to the
    /// file's own (a nested project's among them); elsewhere the node-wide
    /// set.
    ///
    /// # Errors
    ///
    /// As [`Secrets::node`], or a directory on the way whose set cannot be
    /// established.
    pub fn path(rt: &Runtime, c: &Checked<'_>) -> Result<Self, HelperError> {
        if !c.root.projects || c.project.is_none() {
            return Self::node(rt);
        }
        let mut all = Self::empty();
        let mut dir: Option<RelPath> = None;
        let parts: Vec<&str> = c.rel.components().collect();
        for part in parts.iter().take(parts.len().saturating_sub(1)) {
            let next = match &dir {
                None => RelPath::from_component(part),
                Some(d) => d.join(part),
            }
            .map_err(|e| HelperError::internal(e.to_string()))?;
            all.merge(Self::dir(c.root, &next)?);
            dir = Some(next);
        }
        all.check_cap()?;
        Ok(all)
    }

    fn dir(root: &RootFd, rel: &RelPath) -> Result<Self, HelperError> {
        let target = root
            .abs(rel)
            .map_err(|e| helper_error(e, root.name.as_str()))?
            .to_string();
        match scan_dir_secrets(root, rel, &target) {
            Ok(scan) => Self::from_scan(scan),
            // A directory gone between the listing and the scan holds nothing.
            Err(e) if e.kind == ErrorKind::NotFound => Ok(Self::empty()),
            Err(e) => Err(e),
        }
    }

    /// Add more values (a container's own env values).
    pub fn extend<I: IntoIterator<Item = Vec<u8>>>(&mut self, values: I) {
        self.values.extend(values);
    }

    fn check_cap(&self) -> Result<(), HelperError> {
        let total: usize = self
            .values
            .iter()
            .filter(|v| v.len() >= SCRUB_MIN_LEN)
            .map(Vec::len)
            .sum();
        if total > SCRUB_VALUES_MAX {
            return Err(HelperError::limit_exceeded(
                "secret scrub value bytes",
                SCRUB_VALUES_MAX as u64,
                total as u64,
            ));
        }
        Ok(())
    }

    /// The whole set: logs, exec, compose and inspect output.
    ///
    /// # Errors
    ///
    /// `limit_exceeded` past [`SCRUB_VALUES_MAX`].
    pub fn set(&self) -> Result<Arc<SecretSet>, HelperError> {
        SecretSet::new(&self.values)
    }

    /// `file.read`'s view: a value shorter than
    /// [`crate::exec::scrub::FILE_READ_MIN_LEN`] only when it looks random.
    ///
    /// # Errors
    ///
    /// As [`Secrets::set`].
    pub fn file_read_set(&self) -> Result<Arc<SecretSet>, HelperError> {
        SecretSet::new(self.values.iter().filter(|v| kept_for_file_read(v)))
    }
}

/// Error-data keys whose values are identifiers this helper chose (a rule
/// id, a reason, a field name), never text a value could be echoed in. They
/// are kept as they are, so a short value cannot break a rule id the
/// controller parses.
const ID_KEYS: &[&str] = &["rule", "reason", "kind", "field", "op", "method"];

/// `e` with every value of `set` replaced in its message and in the text of
/// its data (compose stderr, refused paths, items), identifier keys
/// ([`ID_KEYS`]) excepted.
pub(super) fn scrub_error(set: &Arc<SecretSet>, mut e: HelperError) -> HelperError {
    if set.is_empty() {
        return e;
    }
    set.scrub_in_place(&mut e.message);
    for (key, value) in e.data.iter_mut() {
        if !ID_KEYS.contains(&key.as_str()) {
            scrub_json(set, value);
        }
    }
    e
}

fn scrub_json(set: &Arc<SecretSet>, v: &mut serde_json::Value) {
    match v {
        serde_json::Value::String(s) => set.scrub_in_place(s),
        serde_json::Value::Array(a) => a.iter_mut().for_each(|x| scrub_json(set, x)),
        serde_json::Value::Object(o) => {
            for (key, value) in o.iter_mut() {
                if !ID_KEYS.contains(&key.as_str()) {
                    scrub_json(set, value);
                }
            }
        }
        _ => {}
    }
}

/// `secret.scrub`: the lines with the set's values replaced. A tenant names
/// one of its projects; the node-wide set is the admin's (`tenant_scope`).
fn scrub_op(
    rt: &Runtime,
    caller: &Caller,
    p: SecretScrubParams,
) -> Result<SecretScrubResult, HelperError> {
    if p.lines.len() > SECRET_SCRUB_LINES_MAX {
        return Err(HelperError::limit_exceeded(
            "secret.scrub lines",
            SECRET_SCRUB_LINES_MAX as u64,
            p.lines.len() as u64,
        ));
    }
    let bytes: usize = p.lines.iter().map(String::len).sum();
    if bytes > SECRET_SCRUB_BYTES_MAX {
        return Err(HelperError::limit_exceeded(
            "secret.scrub bytes",
            SECRET_SCRUB_BYTES_MAX as u64,
            bytes as u64,
        ));
    }
    let secrets = match &p.project {
        Some(project) => {
            caller.require_project(project)?;
            Secrets::project(rt, project)?
        }
        None => {
            if let Caller::Tenant(_) = caller {
                return Err(super::denied(
                    super::caller::TENANT_SCOPE,
                    "node",
                    "secret.scrub without a project uses every project's secrets: a tenant names one of its projects",
                ));
            }
            Secrets::node(rt)?
        }
    };
    let set = secrets.set()?;
    let lines = p.lines.iter().map(|l| set.scrub_str(l)).collect();
    Ok(SecretScrubResult {
        lines,
        redactions: set.redactions(),
    })
}
