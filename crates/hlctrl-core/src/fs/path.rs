//! Component-based path and dataset-name newtypes.
//!
//! The definitions live in [`hlctrl_priv::path`], shared with the node helper
//! so each newtype has exactly one definition; this module re-exports them at
//! their established path. The conversion into [`FsError`] is in
//! [`crate::fs::error`].
//!
//! [`FsError`]: crate::fs::error::FsError

pub use hlctrl_priv::path::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::error::FsError;

    #[test]
    fn colon_is_accepted_in_a_dataset_name() {
        assert!(DatasetName::parse("tank/db:primary").is_ok());
    }

    #[test]
    fn path_error_converts_to_denied() {
        let err = NormPath::parse("/a/../b").unwrap_err();
        let fs: FsError = err.into();
        assert!(matches!(fs, FsError::Denied(_)), "got {fs:?}");
        assert!(fs.to_string().starts_with("Denied: "));
    }
}
