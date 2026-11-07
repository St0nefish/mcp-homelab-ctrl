//! The node's sanoid configuration: `sanoid.get`, `sanoid.set` and
//! `sanoid.remove`, one helper call each, on parsed request types.
//!
//! The helper owns the file, the lock, the validation with sanoid and the
//! compare-and-swap on the file's sha256 (§11.12). This module owns what the
//! controller adds: the argument parsers both ingress paths share, so a value
//! is refused for the same reason by the tool and the CLI, and the one-line
//! changelog subject that records a change with the section before and after.
//! A mutation resolves the dataset it names against the node's own ZFS
//! listing here (`resolve::lookup_dataset`), so both ingress paths behave
//! alike and the helper is sent the listed name: a `set` needs the dataset to
//! exist, a `remove` also accepts the name of an existing section of a dataset
//! that is gone.

use hlctrl_priv::proto::sanoid_ops::{
    ConfSection, Recursive, SanoidChangeResult, SanoidGet, SanoidGetParams, SanoidGetResult,
    SanoidRemove, SanoidRemoveParams, SanoidSet, SanoidSetParams, TemplateName, USE_TEMPLATE_MAX,
};
use hlctrl_priv::proto::stream::Sha256Hex;
use hlctrl_priv::proto::zfs_ops::Dataset;

use crate::error::{HlError, Result};
use crate::fs::resolve::{lookup_dataset, reject_wildcard};
use crate::fs::zfs::ZfsManager;

fn invalid(message: impl Into<String>) -> HlError {
    HlError::InvalidInput {
        message: message.into(),
    }
}

/// A `use_template` name from a caller: the helper's own rule
/// ([`TemplateName::parse`]), no wildcard, rejected rather than altered.
///
/// # Errors
///
/// [`HlError::InvalidInput`].
pub fn parse_template(name: &str) -> Result<TemplateName> {
    reject_wildcard("use_template", name)?;
    TemplateName::parse(name).map_err(|e| invalid(e.to_string()))
}

/// A `recursive` value from a caller: `yes`, `zfs` or `no`.
///
/// # Errors
///
/// [`HlError::InvalidInput`].
pub fn parse_recursive(value: &str) -> Result<Recursive> {
    match value {
        "yes" => Ok(Recursive::Yes),
        "zfs" => Ok(Recursive::Zfs),
        "no" => Ok(Recursive::No),
        other => Err(invalid(format!(
            "recursive {other:?} is not one of yes, zfs, no"
        ))),
    }
}

/// The `expected_sha256` of a mutation: the `sha256` of the last get.
///
/// # Errors
///
/// [`HlError::InvalidInput`].
pub fn parse_expected_sha256(value: &str) -> Result<Sha256Hex> {
    Sha256Hex::parse(value).map_err(|e| invalid(format!("expected_sha256: {e}")))
}

/// A parsed `sanoid.set` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetRequest {
    params: SanoidSetParams,
}

impl SetRequest {
    /// Parse the arguments of a set. At least one key is required; a key left
    /// out is removed from the section.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for a value that does not parse, no key at
    /// all, or more than [`USE_TEMPLATE_MAX`] templates.
    pub fn parse(
        dataset: &Dataset,
        expected_sha256: &str,
        use_template: Option<&[String]>,
        autosnap: Option<bool>,
        autoprune: Option<bool>,
        recursive: Option<&str>,
        process_children_only: Option<bool>,
    ) -> Result<Self> {
        let use_template = match use_template {
            None => None,
            Some([]) => return Err(invalid("use_template names no template")),
            Some(names) if names.len() > USE_TEMPLATE_MAX => {
                return Err(invalid(format!(
                    "use_template names {} templates, at most {USE_TEMPLATE_MAX}",
                    names.len()
                )));
            }
            Some(names) => Some(
                names
                    .iter()
                    .map(|n| parse_template(n))
                    .collect::<Result<Vec<_>>>()?,
            ),
        };
        let recursive = recursive.map(parse_recursive).transpose()?;
        if use_template.is_none()
            && autosnap.is_none()
            && autoprune.is_none()
            && recursive.is_none()
            && process_children_only.is_none()
        {
            return Err(invalid(
                "a section needs at least one of use_template, autosnap, autoprune, \
                 recursive, process_children_only",
            ));
        }
        Ok(Self {
            params: SanoidSetParams {
                dataset: dataset.clone(),
                expected_sha256: parse_expected_sha256(expected_sha256)?,
                use_template,
                autosnap,
                autoprune,
                recursive,
                process_children_only,
            },
        })
    }

    pub fn params(&self) -> &SanoidSetParams {
        &self.params
    }
}

impl ZfsManager {
    /// The node's `sanoid.conf` parsed, with the effective policy of
    /// `dataset` (`sanoid.get`).
    ///
    /// # Errors
    ///
    /// The helper's refusals: `denied` (`sanoid_not_configured`: the node's
    /// policy has no `sanoid` section), `unavailable` on NixOS, `not_found`
    /// for a missing file.
    pub async fn sanoid_get(&self, dataset: &Dataset) -> Result<SanoidGetResult> {
        self.client()
            .call::<SanoidGet>(&SanoidGetParams {
                dataset: Some(dataset.clone()),
            })
            .await
    }

    /// Make `dataset`'s section hold exactly the request's managed keys
    /// (`sanoid.set`). The dataset is resolved against the node's own ZFS
    /// listing first, and the helper is sent the listed name.
    ///
    /// # Errors
    ///
    /// `not_found` for a dataset the node does not list; as
    /// [`sanoid_get`](Self::sanoid_get), and `stale_read` when the file
    /// changed since the get, `conflict` (`zfs_recursion`, `sanoid_conf`),
    /// `schema` for a template that does not exist, `command_failed`
    /// (`data.reason = sanoid_check`, with sanoid's own output) when sanoid
    /// rejects the result, `unavailable` without sanoid or with one older
    /// than 2.1.0 (`data.reason`: `sanoid_too_old`, `sanoid_version_unknown`).
    pub async fn sanoid_set(&self, req: &SetRequest) -> Result<SanoidChangeResult> {
        let listed = lookup_dataset(self, self.host(), req.params().dataset.name()).await?;
        let mut params = req.params().clone();
        params.dataset = Dataset::from(listed);
        self.client().call::<SanoidSet>(&params).await
    }

    /// Delete `dataset`'s section (`sanoid.remove`). The name is resolved
    /// against the node's ZFS listing; a dataset the node no longer lists is
    /// still accepted when the file holds a section of exactly that name (a
    /// stale section must be removable), and then the section's own name is
    /// what the helper is sent.
    ///
    /// # Errors
    ///
    /// `not_found` when the node lists no such dataset and the file has no
    /// section of that name either; as [`sanoid_set`](Self::sanoid_set).
    pub async fn sanoid_remove(
        &self,
        dataset: &Dataset,
        expected_sha256: &str,
    ) -> Result<SanoidChangeResult> {
        let expected_sha256 = parse_expected_sha256(expected_sha256)?;
        let ours = match lookup_dataset(self, self.host(), dataset.name()).await {
            Ok(listed) => Dataset::from(listed),
            Err(HlError::NotFound { .. }) => {
                let wanted = dataset.to_string();
                let file = self
                    .client()
                    .call::<SanoidGet>(&SanoidGetParams { dataset: None })
                    .await?;
                let section = file.sections.iter().find(|s| s.name == wanted);
                match section {
                    Some(s) => Dataset::parse(&s.name).map_err(|e| invalid(e.to_string()))?,
                    None => {
                        return Err(HlError::not_found(format!(
                            "dataset {wanted:?} is not on node {} and has no sanoid section",
                            self.host()
                        )));
                    }
                }
            }
            Err(other) => return Err(other),
        };
        self.client()
            .call::<SanoidRemove>(&SanoidRemoveParams {
                dataset: ours,
                expected_sha256,
            })
            .await
    }
}

/// The keys that reach beyond the one dataset a section names: a grant,
/// whose targets are single names, may not set, change or drop them.
const WIDE_KEYS: [&str; 3] = ["recursive", "process_children_only", "skip_children"];

fn wide_key_of(sections: &[ConfSection], dataset: &Dataset) -> Option<String> {
    let name = dataset.to_string();
    sections
        .iter()
        .filter(|s| s.name == name)
        .flat_map(|s| s.keys.iter())
        .find(|k| WIDE_KEYS.contains(&k.key.as_str()))
        .map(|k| k.key.clone())
}

/// Why a grant may not make this set, or `None`. A set drops every managed
/// key it does not pass, and a grant passes neither `recursive` nor
/// `process_children_only` (and never `skip_children`, which is not a managed
/// key), so a section that already carries any of these cannot be set by a
/// grant: the set would drop it. `sections` come from a
/// `sanoid.get` under the same file sha the set is compared against.
pub fn grant_set_violation(sections: &[ConfSection], dataset: &Dataset) -> Option<String> {
    wide_key_of(sections, dataset).map(|key| {
        format!(
            "the section of {dataset} has `{key}`, which a grant may not change or drop \
             (a set drops managed keys it does not pass)"
        )
    })
}

/// Why a grant may not remove this section, or `None`: it carries `recursive`,
/// `process_children_only` or `skip_children`, which reach beyond the one dataset.
pub fn grant_remove_violation(sections: &[ConfSection], dataset: &Dataset) -> Option<String> {
    wide_key_of(sections, dataset)
        .map(|key| format!("the section of {dataset} has `{key}`, so a grant may not remove it"))
}

/// One line for the changelog: the dataset and its section before and after,
/// each on one line (`;` between its lines), backticks replaced so the entry's
/// code span holds. A section that was not there is `(none)`.
pub fn changelog_subject(dataset: &Dataset, change: &SanoidChangeResult) -> String {
    fn flat(section: &str) -> String {
        let lines: Vec<&str> = section.lines().collect();
        if lines.is_empty() {
            return "(none)".to_string();
        }
        lines.join("; ").replace('`', "'")
    }
    format!(
        "{dataset} sanoid section: {} -> {}",
        flat(&change.before),
        flat(&change.after)
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hlctrl_priv::proto::sanoid_ops::{ConfKey, Effective, EffectiveSource};
    use hlctrl_priv::proto::zfs_ops::{DatasetRow, DatasetType, ZfsList, ZfsListResult};
    use hlctrl_priv::proto::{ErrorKind, HelperError};

    use super::*;
    use crate::priv_client::testing::FakeHelper;

    fn manager(h: &FakeHelper) -> ZfsManager {
        ZfsManager::new(
            Arc::new(h.clone()),
            "box4",
            "hlctrl",
            crate::caller::CallerRole::Admin,
        )
    }

    fn ds(s: &str) -> Dataset {
        Dataset::parse(s).unwrap()
    }

    fn sha() -> String {
        "a".repeat(64)
    }

    fn change(before: &str, after: &str) -> SanoidChangeResult {
        SanoidChangeResult {
            changed: true,
            sha256_before: Sha256Hex::parse(&sha()).unwrap(),
            sha256_after: Sha256Hex::parse(&"b".repeat(64)).unwrap(),
            before: before.to_string(),
            after: after.to_string(),
            kept_keys: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// The node lists exactly `names` (each a leaf, no children).
    fn listed(h: &FakeHelper, names: &'static [&'static str]) {
        h.on::<ZfsList, _>(move |p| {
            let root = p.root.to_string();
            let rows: Vec<DatasetRow> = names
                .iter()
                .filter(|n| **n == root)
                .map(|n| DatasetRow {
                    name: (*n).to_string(),
                    kind: Some(DatasetType::Filesystem),
                    used: Some(1),
                    refer: Some(1),
                    ..DatasetRow::default()
                })
                .collect();
            if rows.is_empty() {
                return Err(HelperError::new(ErrorKind::NotFound, "no such dataset"));
            }
            Ok(ZfsListResult { rows, hidden: 0 })
        });
    }

    fn file_with(sections: &[(&str, &[(&str, &str)])]) -> SanoidGetResult {
        SanoidGetResult {
            sha256: Sha256Hex::parse(&sha()).unwrap(),
            sections: sections
                .iter()
                .map(|(name, keys)| ConfSection {
                    name: (*name).into(),
                    keys: keys
                        .iter()
                        .map(|(k, v)| ConfKey {
                            key: (*k).into(),
                            value: (*v).into(),
                        })
                        .collect(),
                })
                .collect(),
            templates: vec![],
            effective: None,
        }
    }

    #[tokio::test]
    async fn a_set_needs_the_dataset_on_the_node_and_sends_the_listed_name() {
        use hlctrl_priv::proto::method::Method;
        let h = FakeHelper::new();
        listed(&h, &["tank/a"]);
        h.on::<SanoidSet, _>(|p| {
            assert_eq!(p.dataset.to_string(), "tank/a");
            Ok(change("", "[tank/a]\n"))
        });
        let m = manager(&h);
        let req = |d: &str| {
            SetRequest::parse(&ds(d), &sha(), None, Some(false), None, None, None).unwrap()
        };
        assert!(m.sanoid_set(&req("tank/a")).await.unwrap().changed);
        let e = m.sanoid_set(&req("tank/gone")).await.unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
        assert_eq!(h.calls_of(Method::SanoidSet).len(), 1);
    }

    #[tokio::test]
    async fn a_remove_accepts_a_stale_section_and_refuses_an_unknown_name() {
        use hlctrl_priv::proto::method::Method;
        let h = FakeHelper::new();
        listed(&h, &["tank/a"]);
        h.on::<SanoidGet, _>(|p| {
            assert!(p.dataset.is_none());
            Ok(file_with(&[("tank/stale", &[("autosnap", "yes")])]))
        });
        h.on::<SanoidRemove, _>(|p| {
            assert!(matches!(
                p.dataset.to_string().as_str(),
                "tank/a" | "tank/stale"
            ));
            Ok(change("[x]\n", ""))
        });
        let m = manager(&h);
        // A listed dataset: the file is not looked at first.
        m.sanoid_remove(&ds("tank/a"), &sha()).await.unwrap();
        assert!(h.calls_of(Method::SanoidGet).is_empty());
        // Gone from the node, still in the file.
        m.sanoid_remove(&ds("tank/stale"), &sha()).await.unwrap();
        // Neither.
        let e = m.sanoid_remove(&ds("tank/nope"), &sha()).await.unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
        assert_eq!(h.calls_of(Method::SanoidRemove).len(), 2);
    }

    #[test]
    fn a_grant_may_not_set_or_remove_a_section_with_a_wide_key() {
        let file = file_with(&[
            ("tank/z", &[("recursive", "zfs"), ("autosnap", "yes")]),
            ("tank/c", &[("process_children_only", "yes")]),
            ("tank/k", &[("skip_children", "yes")]),
            ("tank/p", &[("autosnap", "yes"), ("hourly", "5")]),
        ]);
        for wide in ["tank/z", "tank/c", "tank/k"] {
            assert!(
                grant_set_violation(&file.sections, &ds(wide)).is_some(),
                "{wide}"
            );
            assert!(
                grant_remove_violation(&file.sections, &ds(wide)).is_some(),
                "{wide}"
            );
        }
        for fine in ["tank/p", "tank/new", "tank"] {
            assert!(
                grant_set_violation(&file.sections, &ds(fine)).is_none(),
                "{fine}"
            );
            assert!(
                grant_remove_violation(&file.sections, &ds(fine)).is_none(),
                "{fine}"
            );
        }
    }

    #[test]
    fn values_are_rejected_not_altered() {
        assert!(parse_recursive("zfs").is_ok());
        for bad in ["", "Yes", "true", "zfs ", "*"] {
            assert!(
                matches!(parse_recursive(bad), Err(HlError::InvalidInput { .. })),
                "{bad:?}"
            );
        }
        assert!(parse_template("production").is_ok());
        for bad in ["", "a,b", "a b", "*", "a?", "-a"] {
            assert!(
                matches!(parse_template(bad), Err(HlError::InvalidInput { .. })),
                "{bad:?}"
            );
        }
        assert!(parse_expected_sha256(&sha()).is_ok());
        for bad in ["", "ABC", &"A".repeat(64), &"a".repeat(63)] {
            assert!(parse_expected_sha256(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_set_needs_a_key_and_few_templates() {
        let d = ds("tank/a");
        let ok = |t: Option<&[String]>, a: Option<bool>| {
            SetRequest::parse(&d, &sha(), t, a, None, None, None)
        };
        assert!(ok(None, Some(false)).is_ok());
        assert!(matches!(ok(None, None), Err(HlError::InvalidInput { .. })));
        assert!(matches!(
            ok(Some(&[]), None),
            Err(HlError::InvalidInput { .. })
        ));
        let nine: Vec<String> = (0..9).map(|i| format!("t{i}")).collect();
        assert!(ok(Some(&nine), None).is_err());
        let bad = vec!["a,b".to_string()];
        assert!(ok(Some(&bad), None).is_err());
        assert!(SetRequest::parse(&d, "nope", None, Some(true), None, None, None).is_err());
        assert!(SetRequest::parse(&d, &sha(), None, None, None, Some("maybe"), None).is_err());
    }

    #[test]
    fn the_changelog_subject_flattens_both_sides() {
        let d = ds("tank/a");
        let c = change("[tank/a]\nautosnap = yes\n", "[tank/a]\nautosnap = no\n");
        assert_eq!(
            changelog_subject(&d, &c),
            "tank/a sanoid section: [tank/a]; autosnap = yes -> [tank/a]; autosnap = no"
        );
        let c = change("", "[tank/a]\nscript = `x`\n");
        assert_eq!(
            changelog_subject(&d, &c),
            "tank/a sanoid section: (none) -> [tank/a]; script = 'x'"
        );
    }

    #[tokio::test]
    async fn get_set_and_remove_send_typed_params_to_the_helper() {
        let h = FakeHelper::new();
        listed(&h, &["tank/a"]);
        h.on::<SanoidGet, _>(|p| {
            assert_eq!(p.dataset.unwrap().to_string(), "tank/a");
            Ok(SanoidGetResult {
                sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
                sections: vec![ConfSection {
                    name: "tank/a".into(),
                    keys: vec![ConfKey {
                        key: "autosnap".into(),
                        value: "no".into(),
                    }],
                }],
                templates: vec![],
                effective: Some(Effective {
                    dataset: Dataset::parse("tank/a").unwrap(),
                    source: Some(EffectiveSource {
                        section: "tank/a".into(),
                        inherited: false,
                        recursive: None,
                    }),
                    contributors: vec!["tank/a".into()],
                    template_chain: vec![],
                    autosnap: Some(false),
                    autoprune: None,
                    notes: vec![],
                }),
            })
        });
        h.on::<SanoidSet, _>(|p| {
            assert_eq!(p.dataset.to_string(), "tank/a");
            assert_eq!(p.autosnap, Some(false));
            assert_eq!(p.recursive, Some(Recursive::Yes));
            assert_eq!(p.use_template.unwrap()[0].as_str(), "production");
            Ok(SanoidChangeResult {
                changed: true,
                sha256_before: p.expected_sha256.clone(),
                sha256_after: Sha256Hex::parse(&"c".repeat(64)).unwrap(),
                before: String::new(),
                after: "[tank/a]\n".into(),
                kept_keys: vec![],
                warnings: vec![],
            })
        });
        h.on::<SanoidRemove, _>(|p| {
            assert_eq!(p.expected_sha256.to_string(), "a".repeat(64));
            Err(HelperError::new(ErrorKind::NotFound, "no such section"))
        });
        let m = manager(&h);
        let got = m.sanoid_get(&ds("tank/a")).await.unwrap();
        assert_eq!(got.effective.unwrap().autosnap, Some(false));
        let req = SetRequest::parse(
            &ds("tank/a"),
            &sha(),
            Some(&["production".to_string()]),
            Some(false),
            None,
            Some("yes"),
            None,
        )
        .unwrap();
        assert!(m.sanoid_set(&req).await.unwrap().changed);
        let e = m.sanoid_remove(&ds("tank/a"), &sha()).await.unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e:?}");
        // A bad sha is refused before the helper is asked.
        assert!(matches!(
            m.sanoid_remove(&ds("tank/a"), "x").await,
            Err(HlError::InvalidInput { .. })
        ));
    }

    #[tokio::test]
    async fn a_helper_refusal_keeps_its_structure() {
        let h = FakeHelper::new();
        listed(&h, &["tank/a"]);
        h.on::<SanoidSet, _>(|_| {
            Err(
                HelperError::new(ErrorKind::CommandFailed, "sanoid rejected it")
                    .with("reason", "sanoid_check")
                    .with("stderr", "FATAL ERROR: bad key"),
            )
        });
        let req =
            SetRequest::parse(&ds("tank/a"), &sha(), None, Some(true), None, None, None).unwrap();
        match manager(&h).sanoid_set(&req).await.unwrap_err() {
            HlError::Helper { error, .. } => {
                assert_eq!(error.kind, ErrorKind::CommandFailed);
                assert_eq!(error.data_str("stderr"), Some("FATAL ERROR: bad key"));
            }
            other => panic!("{other:?}"),
        }
    }
}
