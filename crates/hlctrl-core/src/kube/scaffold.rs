//! A new k3s application as `homelab_k3s_create` and `hlctrl k3s create` make
//! it: one workload with what it is reached by and what it keeps, in the form
//! the manifest standards ask for ([`crate::standards::manifests`]). What it
//! leaves out is edited in afterwards.

use std::collections::BTreeMap;

use hlctrl_priv::proto::docker_ops::ImageRef;
use hlctrl_priv::proto::kube_ops::Namespace;
use hlctrl_priv::proto::kube_write::{KubeApp, KubeCreate, KubeCreateParams, KubeCreated};
use serde_json::{Value, json};

use super::write::{Cluster, app};
use super::{bad_name, role_on};
use crate::error::{HlError, Result};
use crate::lifecycle::scaffold::{abs_path, env_key_ok};

/// A volume of the application: storage that the cluster makes for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Storage {
    /// Where the container sees it.
    pub path: String,
    /// A Kubernetes quantity: `5Gi`.
    pub size: String,
}

/// What a new application is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppSpec {
    pub app: String,
    pub namespace: String,
    pub image: String,
    /// Why the image is on another tag than `latest`.
    pub pin_reason: Option<String>,
    /// The port it listens on, which gives it a Service of the same port.
    pub port: Option<u16>,
    /// The path of a readiness probe; without one the port is probed.
    pub probe_path: Option<String>,
    /// The name an Ingress routes to the port.
    pub host: Option<String>,
    pub env: BTreeMap<String, String>,
    pub storage: Vec<Storage>,
    pub argv: Vec<String>,
}

fn invalid(message: String) -> HlError {
    HlError::InvalidInput { message }
}

/// A name that a workload, a Service and a label can all have.
fn object_name(s: &str) -> Result<()> {
    let edge = |c: Option<char>| c.is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let ok = s.len() <= 50
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && edge(s.chars().last())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if ok {
        Ok(())
    } else {
        Err(invalid(format!(
            "app {s:?} must be a-z, 0-9 and -, start with a letter and not end with -, at most \
             50 characters: its objects are named after it"
        )))
    }
}

fn host_ok(s: &str) -> Result<()> {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    };
    if s.len() <= 253 && s.split('.').all(label) {
        Ok(())
    } else {
        Err(invalid(format!("host {s:?} is not a lower-case DNS name")))
    }
}

fn size_ok(s: &str) -> Result<()> {
    let digits = s.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let ok = !digits.is_empty()
        && digits.len() <= 9
        && !digits.starts_with('0')
        && digits.bytes().all(|b| b.is_ascii_digit())
        && matches!(&s[digits.len()..], "Mi" | "Gi" | "Ti");
    if ok {
        Ok(())
    } else {
        Err(invalid(format!(
            "storage size {s:?} must be a whole number of Mi, Gi or Ti, such as 5Gi"
        )))
    }
}

fn one_line(what: &str, s: &str) -> Result<()> {
    if s.trim().is_empty() || s.len() > 200 || s.chars().any(char::is_control) {
        return Err(invalid(format!(
            "{what} must be one line of at most 200 characters"
        )));
    }
    Ok(())
}

impl AppSpec {
    /// The manifests, as the text of `app.yaml`.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] naming the field that is wrong.
    pub fn manifests(&self) -> Result<String> {
        object_name(&self.app)?;
        self.image_ok()?;
        for k in self.env.keys() {
            env_key_ok(k)?;
        }
        if self.port == Some(0) {
            return Err(invalid("port must be 1 to 65535".into()));
        }
        if self.port.is_none() && (self.host.is_some() || self.probe_path.is_some()) {
            return Err(invalid("host and probe_path need a port".into()));
        }
        if let Some(h) = &self.host {
            host_ok(h)?;
        }
        if let Some(p) = &self.probe_path {
            one_line("probe_path", p)?;
            if !p.starts_with('/') {
                return Err(invalid(format!("probe_path {p:?} must start with /")));
            }
        }

        // An image that is built here comes from no registry.
        let pull = match self.image.starts_with("localhost/") {
            true => "IfNotPresent",
            false => "Always",
        };
        let (name, labels) = (&self.app, json!({"app": self.app}));
        let mut container = json!({
            "name": name,
            "image": self.image,
            "imagePullPolicy": pull,
            "securityContext": {"allowPrivilegeEscalation": false},
        });
        if !self.argv.is_empty() {
            container["args"] = json!(self.argv);
        }
        if !self.env.is_empty() {
            let env: Vec<Value> = self
                .env
                .iter()
                .map(|(k, v)| json!({"name": k, "value": v}))
                .collect();
            container["env"] = json!(env);
        }
        if let Some(port) = self.port {
            container["ports"] = json!([{"containerPort": port}]);
            container["readinessProbe"] = match &self.probe_path {
                Some(path) => json!({"httpGet": {"path": path, "port": port}}),
                None => json!({"tcpSocket": {"port": port}}),
            };
        }
        let mut docs = Vec::new();
        let (mut mounts, mut volumes) = (Vec::new(), Vec::new());
        for (i, s) in self.storage.iter().enumerate() {
            size_ok(&s.size)?;
            let path = abs_path("storage path", &s.path)?;
            let volume = match i {
                0 => "data".to_string(),
                i => format!("data-{}", i + 1),
            };
            let claim = format!("{name}-{volume}");
            mounts.push(json!({"name": volume, "mountPath": path}));
            volumes.push(json!({"name": volume, "persistentVolumeClaim": {"claimName": claim}}));
            docs.push(json!({
                "apiVersion": "v1", "kind": "PersistentVolumeClaim",
                "metadata": {"name": claim},
                "spec": {"accessModes": ["ReadWriteOnce"],
                         "resources": {"requests": {"storage": s.size}}},
            }));
        }
        let mut pod = json!({});
        let mut spec = json!({"replicas": 1, "selector": {"matchLabels": labels}});
        if !mounts.is_empty() {
            container["volumeMounts"] = json!(mounts);
            pod["volumes"] = json!(volumes);
            // Two pods never have the data open at once.
            spec["strategy"] = json!({"type": "Recreate"});
        }
        pod["containers"] = json!([container]);
        spec["template"] = json!({"metadata": {"labels": labels}, "spec": pod});
        docs.push(json!({
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": name}, "spec": spec,
        }));
        if let Some(port) = self.port {
            docs.push(json!({
                "apiVersion": "v1", "kind": "Service", "metadata": {"name": name},
                "spec": {"selector": labels, "ports": [{"port": port}]},
            }));
            if let Some(host) = &self.host {
                let to = json!({"service": {"name": name, "port": {"number": port}}});
                docs.push(json!({
                    "apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
                    "metadata": {"name": name},
                    "spec": {"rules": [{"host": host, "http": {"paths": [
                        {"path": "/", "pathType": "Prefix", "backend": to}]}}]},
                }));
            }
        }
        let mut out = Vec::new();
        for d in &docs {
            out.push(
                hlctrl_priv::yaml::to_string(d)
                    .map_err(|e| invalid(format!("the manifests cannot be written: {e}")))?,
            );
        }
        let text = out.join("---\n");
        Ok(match &self.pin_reason {
            Some(why) => explained(&text, why),
            None => text,
        })
    }

    fn image_ok(&self) -> Result<()> {
        ImageRef::parse(&self.image).map_err(|e| invalid(format!("image: {e}")))?;
        if self.image.contains('@') {
            return Err(invalid(format!(
                "image {:?} is pinned by digest: images run `latest`",
                self.image
            )));
        }
        let last = self.image.rsplit('/').next().unwrap_or(&self.image);
        let pinned = last.split_once(':').is_some_and(|(_, t)| t != "latest");
        match &self.pin_reason {
            Some(why) if pinned => one_line("pin_reason", why),
            Some(_) => Err(invalid("pin_reason is for a tag other than latest".into())),
            None if pinned => Err(invalid(format!(
                "image {:?} is not on `latest`: say why in pin_reason",
                self.image
            ))),
            None => Ok(()),
        }
    }
}

/// `text` with `why` as the comment of the image's line.
fn explained(text: &str, why: &str) -> String {
    let mut done = false;
    let mut out = String::new();
    for l in text.lines() {
        out.push_str(l);
        let key = l.trim_start().trim_start_matches("- ");
        if !done && key.starts_with("image: ") {
            out.push_str("  # ");
            out.push_str(why.trim());
            done = true;
        }
        out.push('\n');
    }
    out
}

impl Cluster<'_> {
    /// Make the directory of the application `spec` describes. Nothing is
    /// applied.
    ///
    /// # Errors
    ///
    /// [`AppSpec::manifests`]'s; the helper's: `conflict` (`exists`) when the
    /// directory is there, `denied` (`tenant_scope`) for a namespace that is
    /// not the tenant's.
    pub async fn create(&self, node: &str, spec: &AppSpec) -> Result<KubeCreated> {
        let manifests = spec.manifests()?;
        self.client(node)?
            .call::<KubeCreate>(&KubeCreateParams {
                role: role_on(self.scope, node)?,
                app: app(&spec.app)?,
                namespace: Namespace::parse(&spec.namespace).map_err(bad_name)?,
                manifests,
            })
            .await
    }
}

/// A created application as both edges give it.
///
/// # Errors
///
/// As [`AppSpec::manifests`].
pub fn created_body(
    node: &str,
    spec: &AppSpec,
    done: &KubeCreated,
    changelog: Value,
) -> Result<Value> {
    Ok(json!({
        "node": node,
        "app": spec.app,
        "namespace": spec.namespace,
        "dir": done.dir,
        "files": {"app.yaml": spec.manifests()?, "kustomization.yaml": done.kustomization},
        "changelog": changelog,
        "next": [{"tool": "homelab_k3s_diff", "args": {"node": node, "app": spec.app}},
                 {"tool": "homelab_k3s_apply", "args": {"node": node, "app": spec.app}}],
    }))
}

/// What the changelog says of it.
pub fn created_subject(app: &KubeApp) -> String {
    format!("application {} created", app.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> AppSpec {
        AppSpec {
            app: "web".into(),
            namespace: "media".into(),
            image: "ghcr.io/a/web".into(),
            ..AppSpec::default()
        }
    }

    #[test]
    fn the_whole_of_an_application() {
        let s = AppSpec {
            image: "postgres:16".into(),
            pin_reason: Some("a major breaks the data".into()),
            port: Some(8080),
            probe_path: Some("/healthz".into()),
            host: Some("web.example.com".into()),
            env: BTreeMap::from([("DEBUG".into(), "yes".into())]),
            storage: vec![
                Storage {
                    path: "/data".into(),
                    size: "5Gi".into(),
                },
                Storage {
                    path: "/cache".into(),
                    size: "100Mi".into(),
                },
            ],
            argv: vec!["serve".into(), "--x: y # z".into()],
            ..spec()
        };
        let text = s.manifests().unwrap();
        assert!(
            text.contains("image: postgres:16  # a major breaks the data\n"),
            "{text}"
        );
        let docs: Vec<Value> = text
            .split("---\n")
            .map(|d| hlctrl_priv::yaml::from_str(d, hlctrl_priv::yaml::Profile::Document).unwrap())
            .collect();
        let kinds: Vec<&str> = docs.iter().map(|d| d["kind"].as_str().unwrap()).collect();
        assert_eq!(
            kinds,
            [
                "PersistentVolumeClaim",
                "PersistentVolumeClaim",
                "Deployment",
                "Service",
                "Ingress"
            ]
        );
        let c = &docs[2]["spec"]["template"]["spec"]["containers"][0];
        assert_eq!(
            c["env"],
            json!([{"name": "DEBUG", "value": "yes"}]),
            "{text}"
        );
        assert_eq!(c["args"], json!(["serve", "--x: y # z"]));
        assert_eq!(c["readinessProbe"]["httpGet"]["path"], "/healthz");
        assert_eq!(
            c["volumeMounts"][1],
            json!({"name": "data-2", "mountPath": "/cache"})
        );
        assert_eq!(docs[1]["metadata"]["name"], "web-data-2");
        assert_eq!(docs[2]["spec"]["strategy"]["type"], "Recreate");
    }

    #[test]
    fn an_image_of_ours_is_not_pulled() {
        for (image, policy) in [
            ("localhost/web/app", "IfNotPresent"),
            ("localhost:5000/web", "Always"),
            ("web", "Always"),
        ] {
            let s = AppSpec {
                image: image.into(),
                ..spec()
            };
            let text = s.manifests().unwrap();
            assert!(
                text.contains(&format!("imagePullPolicy: {policy}\n")),
                "{text}"
            );
        }
    }

    #[test]
    fn a_name_stays_a_name() {
        for app in ["no", "null", "y", "on", "true"] {
            let s = AppSpec {
                app: app.into(),
                ..spec()
            };
            let text = s.manifests().unwrap();
            assert!(!text.contains(&format!(": {app}\n")), "{text}");
        }
    }

    #[test]
    fn a_worker_has_no_service() {
        let text = spec().manifests().unwrap();
        assert!(!text.contains("---") && !text.contains("Service"), "{text}");
    }

    #[test]
    fn what_is_refused() {
        type Change = fn(&mut AppSpec);
        let cases: &[(&str, Change)] = &[
            ("app", |s| s.app = "Web".into()),
            ("app", |s| s.app = "web-".into()),
            ("digest", |s| {
                s.image = format!("a@sha256:{}", "0".repeat(64))
            }),
            ("pin_reason", |s| s.image = "a:1".into()),
            ("pin_reason", |s| s.pin_reason = Some("x".into())),
            ("one line", |s| {
                s.image = "a:1".into();
                s.pin_reason = Some("x\nkind: Role".into());
            }),
            ("need a port", |s| s.host = Some("a.b".into())),
            ("DNS", |s| {
                s.port = Some(1);
                s.host = Some("A.b".into());
            }),
            ("start with /", |s| {
                s.port = Some(1);
                s.probe_path = Some("x".into());
            }),
            ("size", |s| {
                s.storage = vec![Storage {
                    path: "/a".into(),
                    size: "5G".into(),
                }]
            }),
            ("relative", |s| {
                s.storage = vec![Storage {
                    path: "a".into(),
                    size: "5Gi".into(),
                }]
            }),
            ("environment", |s| {
                s.env.insert("A B".into(), String::new());
            }),
        ];
        for (want, change) in cases {
            let mut s = spec();
            change(&mut s);
            let e = s.manifests().unwrap_err();
            assert!(matches!(e, HlError::InvalidInput { .. }), "{want}: {e}");
            if *want != "relative" {
                assert!(e.to_string().contains(want), "{want}: {e}");
            }
        }
    }
}
