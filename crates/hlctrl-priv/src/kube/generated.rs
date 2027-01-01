//! Which Kubernetes Secrets the files the helper scans produce.
//!
//! The helper may not read a Secret, so it knows a pod's secret values only
//! from the files they were made from. A kustomize `secretGenerator` entry
//! that reads nothing but the `secrets/` beside its kustomization makes a
//! Secret whose every value is in the scrub set. Any other Secret (an entry
//! with literals or a file elsewhere, a manifest, one made in the cluster) is
//! not accounted for.
//!
//! The values of a file changed after the last apply are the new ones, while
//! a pod may still hold the old: the scrub is of what the files hold now.

use serde_json::Value;

use crate::yaml::{self, Profile};

/// The names kustomize reads a kustomization from.
pub const FILES: [&str; 3] = ["kustomization.yaml", "kustomization.yml", "Kustomization"];

/// The length of the content hash kustomize adds to a generated name.
const HASH_LEN: usize = 10;

/// One Secret a kustomization makes from its `secrets/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generated {
    namespace: String,
    name: String,
}

impl Generated {
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Whether the Secret `name` of `namespace` is this one, with or without
    /// kustomize's content hash.
    pub fn produces(&self, namespace: &str, name: &str) -> bool {
        self.namespace == namespace
            && name.strip_prefix(self.name.as_str()).is_some_and(|rest| {
                rest.is_empty()
                    || rest.strip_prefix('-').is_some_and(|hash| {
                        hash.len() == HASH_LEN
                            && hash
                                .bytes()
                                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                    })
            })
    }
}

/// Whether the path of a generator source lies in the `secrets/` beside the
/// kustomization.
fn in_secrets(path: &str) -> bool {
    path.strip_prefix("./")
        .unwrap_or(path)
        .strip_prefix("secrets/")
        .is_some_and(|rest| !rest.split('/').any(|c| c == ".."))
}

/// The Secrets a kustomization makes from its `secrets/` alone. One that does
/// not parse makes none.
pub fn parse(text: &str) -> Vec<Generated> {
    let Ok(v) = yaml::from_str::<Value>(text, Profile::Document) else {
        return Vec::new();
    };
    let field = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    // It renames what it generates: the names would not be found again.
    if field(&v, "namePrefix").is_some() || field(&v, "nameSuffix").is_some() {
        return Vec::new();
    }
    let all = field(&v, "namespace");
    v.get("secretGenerator")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|g| {
            let mut sources = 0;
            for (key, value) in g.as_object()? {
                let paths: Vec<&str> = match key.as_str() {
                    "files" | "envs" => value
                        .as_array()?
                        .iter()
                        .map(Value::as_str)
                        .collect::<Option<_>>()?,
                    "env" => vec![value.as_str()?],
                    "name" | "namespace" | "type" | "options" => continue,
                    // `literals`, `behavior` (adds to another's): values
                    // that no scanned file holds.
                    _ => return None,
                };
                for p in paths {
                    // `<key>=<path>` names the key of a file.
                    let path = p.split_once('=').map_or(p, |(_, path)| path);
                    if !in_secrets(path) {
                        return None;
                    }
                    sources += 1;
                }
            }
            (sources > 0).then_some(())?;
            Some(Generated {
                namespace: all
                    .clone()
                    .or_else(|| field(g, "namespace"))
                    .unwrap_or_else(|| "default".to_string()),
                name: field(g, "name")?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_generator_of_secrets_files_is_accounted_for() {
        let got = parse(
            "secretGenerator:\n\
             - {name: env, namespace: media, envs: [secrets/a.env]}\n\
             - {name: file, namespace: media, files: [key=secrets/b, ./secrets/c]}\n\
             - {name: literal, namespace: media, envs: [secrets/a.env], literals: [a=b]}\n\
             - {name: elsewhere, namespace: media, files: [config/key]}\n\
             - {name: up, namespace: media, files: [secrets/../../x/key]}\n\
             - {name: merged, namespace: media, behavior: merge, envs: [secrets/a.env]}\n\
             - {name: empty, namespace: media}\n\
             - {name: nowhere, envs: [secrets/a.env]}\n",
        );
        let names: Vec<(&str, &str)> = got
            .iter()
            .map(|g| (g.namespace.as_str(), g.name.as_str()))
            .collect();
        assert_eq!(
            names,
            [("media", "env"), ("media", "file"), ("default", "nowhere")]
        );
        for none in ["", "not: [closed", "namePrefix: x-\nsecretGenerator: []"] {
            assert_eq!(parse(none), []);
        }
    }

    #[test]
    fn the_kustomizations_namespace_wins_and_the_hash_is_optional() {
        let g = &parse(
            "namespace: media\nsecretGenerator:\n- {name: env, namespace: x, env: secrets/a}\n",
        )[0];
        assert!(g.produces("media", "env"));
        assert!(g.produces("media", "env-5f6kt2h9m8"));
        assert!(!g.produces("x", "env"));
        for other in ["env-prod", "env-5f6kt2h9m8x", "environment", "envs"] {
            assert!(!g.produces("media", other), "{other}");
        }
    }
}
