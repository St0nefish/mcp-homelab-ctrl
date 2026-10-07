//! The device identity of a ZFS dataset's mounts.
//!
//! The node helper reads `/proc/self/mountinfo` (`proc.mounts`) and nfsd's
//! client table (`nfsd.clients`) and reports a device as decimal
//! `major:minor` in both; the destroy preflight matches the two on
//! [`DevId`]. Nothing on this side parses a mount table.

use std::fmt;

use serde::Serialize;

use crate::fs::error::FsError;

/// A device number as `major:minor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DevId {
    pub major: u32,
    pub minor: u32,
}

impl DevId {
    /// Parse the helper's decimal `major:minor`.
    ///
    /// # Errors
    /// [`FsError::Parse`] unless the value is two decimal integers joined by
    /// one `:`.
    pub fn parse_decimal(s: &str) -> Result<Self, FsError> {
        let parse = |part: &str| {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(FsError::Parse(format!(
                    "invalid device number {s:?}: expected decimal major:minor"
                )));
            }
            part.parse::<u32>()
                .map_err(|e| FsError::Parse(format!("invalid device number {s:?}: {e}")))
        };
        let (major, minor) = s
            .split_once(':')
            .ok_or_else(|| FsError::Parse(format!("invalid device number {s:?}: missing ':'")))?;
        Ok(Self {
            major: parse(major)?,
            minor: parse(minor)?,
        })
    }
}

impl fmt::Display for DevId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.major, self.minor)
    }
}

impl Serialize for DevId {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// Is `source` the dataset `dataset`, a descendant (`dataset/...`), or a
/// snapshot of either (`dataset@...`, `dataset/child@...`)?
///
/// Component-wise: `tank/app2` is not within `tank/app`.
pub fn source_within(source: &str, dataset: &str) -> bool {
    match source.strip_prefix(dataset) {
        Some(rest) => rest.is_empty() || rest.starts_with('/') || rest.starts_with('@'),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_decimal_reads_major_minor() {
        assert_eq!(
            DevId::parse_decimal("0:217").unwrap(),
            DevId {
                major: 0,
                minor: 217
            }
        );
        assert_eq!(
            DevId::parse_decimal("259:70000").unwrap().to_string(),
            "259:70000"
        );
        for bad in ["", "0", "0:", ":1", "00:2c", "-1:2", "1:2:3", " 1:2"] {
            assert!(
                matches!(DevId::parse_decimal(bad), Err(FsError::Parse(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn source_within_is_component_wise() {
        assert!(source_within("tank/app", "tank/app"));
        assert!(source_within("tank/app/db", "tank/app"));
        assert!(source_within("tank/app@snap", "tank/app"));
        assert!(source_within("tank/app/db@snap", "tank/app"));
        assert!(!source_within("tank/app2", "tank/app"));
        assert!(!source_within("tank", "tank/app"));
    }
}
