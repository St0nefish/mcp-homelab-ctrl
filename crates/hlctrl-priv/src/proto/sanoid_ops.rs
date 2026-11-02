//! Typed params and results of the `sanoid.*` ops (§11.12).
//!
//! The ops read and edit the node's `sanoid.conf`, the file named by the
//! policy's `sanoid.config`. A mutation is a compare-and-swap on the sha256
//! of the whole file, and its keys are a closed set: `use_template`,
//! `autosnap`, `autoprune`, `recursive` and `process_children_only`. Nothing
//! is sanitized: a value is accepted whole or refused.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::method::Method;
use super::ops::Op;
use super::stream::Sha256Hex;
use super::types::NameError;
use super::zfs_ops::Dataset;

/// The most templates one `use_template` names.
pub const USE_TEMPLATE_MAX: usize = 8;

/// A `[template_NAME]` section's name without the `template_` prefix:
/// `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`. No comma (sanoid splits
/// `use_template` on it), space, `=`, `#`, `;` or bracket can be expressed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct TemplateName(String);

impl TemplateName {
    /// # Errors
    ///
    /// [`NameError`] naming the rule.
    pub fn parse(s: &str) -> Result<Self, NameError> {
        let fail = |rule: &'static str| NameError {
            what: "template name",
            value: s.chars().take(128).collect(),
            rule,
        };
        let mut chars = s.chars();
        if !chars.next().is_some_and(|c| c.is_ascii_alphanumeric()) {
            return Err(fail("must start with [A-Za-z0-9]"));
        }
        if s.len() > 64 {
            return Err(fail("at most 64 bytes"));
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')) {
            return Err(fail("must match [A-Za-z0-9][A-Za-z0-9_.-]{0,63}"));
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TemplateName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for TemplateName {
    type Error = NameError;
    fn try_from(s: String) -> Result<Self, NameError> {
        Self::parse(&s)
    }
}

impl From<TemplateName> for String {
    fn from(v: TemplateName) -> String {
        v.0
    }
}

/// The `recursive` key: `yes` (sanoid manages every descendant with this
/// section's values, each still snapshotted on its own), `zfs` (one recursive
/// `zfs snapshot` of the whole subtree; sanoid turns `autosnap` off for every
/// descendant section but still prunes by its values) or
/// `no`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Recursive {
    Yes,
    Zfs,
    No,
}

impl Recursive {
    pub const fn as_str(self) -> &'static str {
        match self {
            Recursive::Yes => "yes",
            Recursive::Zfs => "zfs",
            Recursive::No => "no",
        }
    }
}

impl fmt::Display for Recursive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One `key = value` line of a section, the value as sanoid reads it (padding
/// around the `=` and at the line's ends removed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ConfKey {
    pub key: String,
    pub value: String,
}

/// A `[section]` that is not a template, in file order. `name` is the text
/// between the brackets, which sanoid takes as the dataset (or its `path`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ConfSection {
    pub name: String,
    pub keys: Vec<ConfKey>,
}

/// A `[template_NAME]` section; `name` is without the prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct ConfTemplate {
    pub name: String,
    pub keys: Vec<ConfKey>,
}

/// Which section's values reach a dataset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct EffectiveSource {
    /// The section name.
    pub section: String,
    /// False when the section is the dataset's own; true when it is an
    /// ancestor's `recursive = yes|zfs` that reaches the dataset.
    pub inherited: bool,
    /// That section's own `recursive` value, when it has one sanoid reads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recursive: Option<Recursive>,
}

/// What sanoid does for one dataset, worked out from the file the way
/// sanoid's own configuration pass works (the file's section order matters:
/// a recursive ancestor listed after a descendant's section overwrites it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct Effective {
    pub dataset: Dataset,
    /// `None`: no section reaches the dataset; sanoid does nothing for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<EffectiveSource>,
    /// Every section that touches the dataset, in the order sanoid applies
    /// them; the last one wins where they set the same key.
    pub contributors: Vec<String>,
    /// The `use_template` names of the source section, in order.
    pub template_chain: Vec<String>,
    /// `None`: not set by any section, template or default sanoid defaults
    /// file this helper could read, or not a value sanoid recognises.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autosnap: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autoprune: Option<bool>,
    pub notes: Vec<String>,
}

/// `sanoid.get`.
pub struct SanoidGet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SanoidGetParams {
    /// A dataset to work the effective policy out for.
    #[serde(default)]
    pub dataset: Option<Dataset>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SanoidGetResult {
    /// The sha256 of the whole file: the `expected_sha256` of a mutation.
    pub sha256: Sha256Hex,
    pub sections: Vec<ConfSection>,
    pub templates: Vec<ConfTemplate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective: Option<Effective>,
}

impl Op for SanoidGet {
    const METHOD: Method = Method::SanoidGet;
    type Params = SanoidGetParams;
    type Result = SanoidGetResult;
}

/// `sanoid.set`: make `dataset`'s section hold exactly the given managed
/// keys. A managed key left out is removed from the section; any other key
/// the section carries is kept as it is. At least one key is required.
pub struct SanoidSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SanoidSetParams {
    pub dataset: Dataset,
    /// The `sha256` of the last `sanoid.get`.
    pub expected_sha256: Sha256Hex,
    /// Each must name an existing `[template_NAME]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_template: Option<Vec<TemplateName>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autosnap: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autoprune: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recursive: Option<Recursive>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_children_only: Option<bool>,
}

/// `sanoid.remove`: delete `dataset`'s section.
pub struct SanoidRemove;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SanoidRemoveParams {
    pub dataset: Dataset,
    pub expected_sha256: Sha256Hex,
}

/// `sanoid.set` / `sanoid.remove`: what changed. `before` and `after` are the
/// section's text exactly as in the file (line endings included), empty when
/// the section does not exist on that side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub struct SanoidChangeResult {
    /// False when the file already held what was asked; nothing was written.
    pub changed: bool,
    pub sha256_before: Sha256Hex,
    pub sha256_after: Sha256Hex,
    pub before: String,
    pub after: String,
    /// Keys the section carries that this op does not manage, kept as they
    /// were.
    pub kept_keys: Vec<String>,
    /// Things that went wrong after the file was replaced, so the change
    /// stands (for instance the directory sync after the rename failed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl Op for SanoidSet {
    const METHOD: Method = Method::SanoidSet;
    type Params = SanoidSetParams;
    type Result = SanoidChangeResult;
}

impl Op for SanoidRemove {
    const METHOD: Method = Method::SanoidRemove;
    type Params = SanoidRemoveParams;
    type Result = SanoidChangeResult;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn template_names_are_closed() {
        for ok in ["production", "a", "prod-2.1_x"] {
            assert!(TemplateName::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-a",
            "a,b",
            "a b",
            "a=b",
            "a]",
            "a#",
            "a;",
            &"x".repeat(65),
        ] {
            assert!(TemplateName::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn set_params_refuse_unknown_keys_and_bad_values() {
        let sha = "0".repeat(64);
        let ok = json!({"dataset": "tank/a", "expected_sha256": sha, "autosnap": false});
        assert!(serde_json::from_value::<SanoidSetParams>(ok).is_ok());
        for bad in [
            json!({"dataset": "tank/a", "expected_sha256": sha, "hourly": 5}),
            json!({"dataset": "tank/a", "expected_sha256": sha, "recursive": "maybe"}),
            json!({"dataset": "tank/a", "expected_sha256": sha, "autosnap": "yes"}),
            json!({"dataset": "tank//a", "expected_sha256": sha}),
            json!({"dataset": "tank/a", "expected_sha256": "ABC"}),
            json!({"dataset": "tank/a", "expected_sha256": sha, "use_template": ["a,b"]}),
        ] {
            assert!(
                serde_json::from_value::<SanoidSetParams>(bad.clone()).is_err(),
                "{bad}"
            );
        }
    }
}
