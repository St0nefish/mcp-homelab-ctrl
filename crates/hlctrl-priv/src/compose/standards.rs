//! The sources `compose.config` reports for the controller's compose
//! standards checks (`hlctrl_core::standards`): every raw compose file
//! compose reads for the project, each with `${PROJECT_BASE_PATH}` as compose
//! resolves it there, and the render cut to the keys the checks read.
//!
//! The helper judges nothing here: the standards are a server-side matter,
//! decided per caller by the controller. It only reads what the controller
//! cannot: the files through the project's directory fd, and the variables
//! from the project's env files ([`super::interp`], the same resolution the
//! bind check uses, so an included file sees the including project's
//! `PROJECT_BASE_PATH`).

use serde_json::{Map, Value};

use crate::proto::docker_ops::{
    NamedNetwork, STANDARDS_SERVICE_KEYS, STANDARDS_SOURCES_MAX, StandardsFile, StandardsSources,
};
use crate::proto::error::HelperError;
use crate::proto::types::RelPath;

use super::{Opened, collect_refs_visiting, interp, join, read_project_file};

/// The variable the standards resolve in each file.
pub const BASE_PATH_VAR: &str = "PROJECT_BASE_PATH";

/// The standards sources of `o`, with `candidate` in place of its file, and
/// `rendered` (`docker compose config --format json`) cut to what the
/// checks read.
///
/// # Errors
///
/// `internal` when `rendered` is not JSON (compose's own output).
pub fn sources(
    rt: &crate::ops::Runtime,
    o: &Opened<'_>,
    candidate: Option<(&RelPath, &[u8])>,
    rendered: &[u8],
) -> Result<StandardsSources, HelperError> {
    let dir = &o.project.abs_dir;
    let mut start = Vec::new();
    for f in &o.project.files {
        let content = candidate.filter(|(c, _)| *c == f).map(|(_, b)| b.to_vec());
        start.push((join(dir, f.as_str())?, content));
    }
    let mut files: Vec<StandardsFile> = Vec::new();
    let mut omitted = Vec::new();
    let mut total = 0usize;
    let _ = collect_refs_visiting(
        dir,
        start,
        &mut |abs| {
            let rel = abs.components()[dir.depth()..].join("/");
            read_project_file(o, &rel).map_err(|e| e.message)
        },
        &mut |v| {
            let path = v.path.to_string();
            if files.iter().any(|f| f.path == path) || omitted.contains(&path) {
                return;
            }
            if total + v.text.len() > STANDARDS_SOURCES_MAX {
                omitted.push(path);
                return;
            }
            total += v.text.len();
            let (base_path, base_path_unresolved) = base_path(v.env);
            files.push(StandardsFile {
                path,
                text: v.text.to_string(),
                included: v.included,
                base_path,
                base_path_unresolved,
            });
        },
    );
    let render = trimmed_render(rendered)?;
    let networks = live_networks(rt, &render)?;
    let image_healthchecks = image_healthchecks(rt, &render);
    let image_tools = image_tools(rt, &render);
    Ok(StandardsSources {
        project_dir: dir.to_string(),
        files,
        render,
        omitted,
        networks,
        image_healthchecks,
        image_tools,
    })
}

/// The HEALTHCHECK of each image a service of `render` without its own
/// `healthcheck` runs, for the images the node has that carry one. A
/// suggestion only: an image the node lacks, or a read that fails, is left
/// out.
/// The probing tools of each image a service of `render` with no
/// healthcheck of its own, or a disabled one, runs: read from its overlay2
/// layers, existence only. An image whose layers cannot be read, or any
/// lookup that cannot be told, is left out.
fn image_tools(
    rt: &crate::ops::Runtime,
    render: &Value,
) -> std::collections::BTreeMap<String, crate::proto::docker_ops::ImageTools> {
    let mut out = std::collections::BTreeMap::new();
    let Some(services) = render.get("services").and_then(Value::as_object) else {
        return out;
    };
    for s in services.values() {
        let hc = s.get("healthcheck");
        let wants = hc.is_none_or(|h| {
            h.get("disable").and_then(Value::as_bool) == Some(true) || h.get("test").is_none()
        });
        let Some(image) = s.get("image").and_then(Value::as_str) else {
            continue;
        };
        if !wants || out.contains_key(image) {
            continue;
        }
        if let Some(t) = probe_tools(rt, image) {
            out.insert(image.to_string(), t);
        }
    }
    out
}

/// [`image_tools`] for one image.
fn probe_tools(
    rt: &crate::ops::Runtime,
    image: &str,
) -> Option<crate::proto::docker_ops::ImageTools> {
    let r = crate::proto::docker_ops::ImageRef::parse(image).ok()?;
    let dirs = crate::docker::image_layers(&rt.programs, &r)?;
    let dirs: Vec<crate::path::NormPath> = dirs
        .iter()
        .map(|d| crate::path::NormPath::parse(d).ok())
        .collect::<Option<_>>()?;
    let layers = crate::fsops::layers::Layers::open(&dirs).ok()?;
    let any = |paths: &[&str]| -> Option<bool> {
        let mut found = false;
        for p in paths {
            found |= layers.contains(p)?;
        }
        Some(found)
    };
    Some(crate::proto::docker_ops::ImageTools {
        shell: any(&["bin/sh", "usr/bin/sh"])?,
        curl: any(&["usr/bin/curl", "bin/curl", "usr/local/bin/curl"])?,
        wget: any(&["usr/bin/wget", "bin/wget"])?,
        busybox: any(&["bin/busybox", "usr/bin/busybox"])?,
    })
}

fn image_healthchecks(
    rt: &crate::ops::Runtime,
    render: &Value,
) -> std::collections::BTreeMap<String, crate::proto::docker_ops::ImageHealthcheck> {
    let mut out = std::collections::BTreeMap::new();
    let Some(services) = render.get("services").and_then(Value::as_object) else {
        return out;
    };
    for s in services.values() {
        if s.get("healthcheck").is_some() {
            continue;
        }
        let Some(image) = s.get("image").and_then(Value::as_str) else {
            continue;
        };
        if out.contains_key(image) {
            continue;
        }
        let Ok(r) = crate::proto::docker_ops::ImageRef::parse(image) else {
            continue;
        };
        if let Ok(Some(i)) = crate::docker::image_inspect(&rt.programs, &r)
            && let Some(h) = i.healthcheck
            && h.test.first().is_none_or(|t| t != "NONE")
        {
            out.insert(image.to_string(), h);
        }
    }
    out
}

/// The live docker network of each network `render` names (its `name`,
/// else its key), for those docker lists.
fn live_networks(
    rt: &crate::ops::Runtime,
    render: &Value,
) -> Result<Vec<NamedNetwork>, HelperError> {
    let named: Vec<String> = render
        .get("networks")
        .and_then(Value::as_object)
        .map(|nets| {
            nets.iter()
                .map(|(k, d)| {
                    d.get("name")
                        .and_then(Value::as_str)
                        .unwrap_or(k)
                        .to_string()
                })
                .collect()
        })
        .unwrap_or_default();
    if named.is_empty() {
        return Ok(Vec::new());
    }
    let listed = crate::docker::network_names(&rt.programs)?;
    let wanted: Vec<&crate::docker::args::NetworkName> = listed
        .iter()
        .filter(|n| named.iter().any(|m| m == n.as_str()))
        .collect();
    Ok(crate::docker::network_detail(&rt.programs, &wanted)?
        .into_iter()
        .map(|(name, live)| NamedNetwork {
            name,
            spec: live.spec,
            live: true,
        })
        .collect())
}

/// `${PROJECT_BASE_PATH}` in `env`: its value, or why it is not known
/// (`None` for both when nothing sets it).
fn base_path(env: &interp::Env) -> (Option<String>, Option<String>) {
    match interp::substitute(&format!("${{{BASE_PATH_VAR}}}"), env) {
        Ok(v) => (Some(v), None),
        Err(interp::Unresolved::Unset(_)) => (None, None),
        Err(e) => (None, Some(e.to_string())),
    }
}

/// `rendered` with only its top-level `name`, `networks`, `secrets` and
/// `configs`, and of each service the [`STANDARDS_SERVICE_KEYS`].
///
/// # Errors
///
/// `internal` when `rendered` is not a JSON object.
pub fn trimmed_render(rendered: &[u8]) -> Result<Value, HelperError> {
    let full: Value = serde_json::from_slice(rendered).map_err(|e| {
        HelperError::internal(format!("compose config output: {e}"))
            .with("reason", "unparsable_output")
    })?;
    let Value::Object(top) = full else {
        return Err(
            HelperError::internal("compose config output is not an object")
                .with("reason", "unparsable_output"),
        );
    };
    let mut out = Map::new();
    for key in ["name", "networks"] {
        if let Some(v) = top.get(key) {
            out.insert(key.to_string(), v.clone());
        }
    }
    for key in ["secrets", "configs"] {
        if let Some(Value::Object(defs)) = top.get(key) {
            let kept: Map<String, Value> = defs
                .iter()
                .map(|(k, d)| {
                    let mut m = Map::new();
                    if let Value::Object(d) = d {
                        for f in ["file", "name", "external"] {
                            if let Some(v) = d.get(f) {
                                m.insert(f.to_string(), v.clone());
                            }
                        }
                    }
                    (k.clone(), Value::Object(m))
                })
                .collect();
            out.insert(key.to_string(), Value::Object(kept));
        }
    }
    if let Some(Value::Object(services)) = top.get("services") {
        let kept: Map<String, Value> = services
            .iter()
            .map(|(name, s)| {
                let mut m = Map::new();
                if let Value::Object(s) = s {
                    for k in STANDARDS_SERVICE_KEYS {
                        if let Some(v) = s.get(*k) {
                            m.insert((*k).to_string(), v.clone());
                        }
                    }
                }
                (name.clone(), Value::Object(m))
            })
            .collect();
        out.insert("services".to_string(), Value::Object(kept));
    }
    Ok(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_render_keeps_only_what_the_standards_read() {
        let rendered = json!({
            "name": "web",
            "services": {"app": {
                "image": "nginx:1", "environment": {"TOKEN": "s3cret"},
                "networks": {"net-web": null}, "labels": {"a": "b"},
                "volumes": [{"type": "bind", "source": "/p/web/data", "target": "/d"}],
            }},
            "networks": {"net-web": {"name": "net-web", "internal": true}},
            "volumes": {"v": {}},
            "secrets": {"s": {"file": "/p/web/secrets/s", "content": "x"}},
        });
        let got = trimmed_render(rendered.to_string().as_bytes()).unwrap();
        assert_eq!(
            got,
            json!({
                "name": "web",
                "services": {"app": {
                    "image": "nginx:1", "networks": {"net-web": null}, "labels": {"a": "b"},
                    "volumes": [{"type": "bind", "source": "/p/web/data", "target": "/d"}],
                }},
                "networks": {"net-web": {"name": "net-web", "internal": true}},
                "secrets": {"s": {"file": "/p/web/secrets/s"}},
            })
        );
        assert!(trimmed_render(b"[]").is_err());
    }

    #[test]
    fn the_base_path_resolves_from_the_env_files() {
        assert_eq!(
            base_path(&interp::Env::text("PROJECT_BASE_PATH=/p/web\n")),
            (Some("/p/web".into()), None)
        );
        assert_eq!(base_path(&interp::Env::default()), (None, None));
        let (v, why) = base_path(&interp::Env::text("PROJECT_BASE_PATH=$X\n"));
        assert_eq!(v, None);
        assert!(why.unwrap().starts_with("PROJECT_BASE_PATH unknown"));
    }
}
