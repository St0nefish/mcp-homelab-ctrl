//! The files in a k3s application's `secrets/`, which its kustomization's
//! `secretGenerator` reads: what `homelab_secret_*` does with `app`, and
//! `hlctrl k3s secret-*`.
//!
//! The helper decides whether the application is the caller's and where its
//! directory is, so every call starts with its listing ([`Cluster::app_secrets`])
//! and a write goes to what that said. No value is returned or logged. A
//! write reaches the cluster with the next apply.

use serde::Serialize;
use serde_json::{Value, json};

use hlctrl_priv::proto::fs_ops::{SecretInfo, SecretKind, SecretPutResult};
use hlctrl_priv::proto::kube_write::{
    KubeApp, KubeSecretCopy, KubeSecretCopyParams, KubeSecretDelete, KubeSecretDeleteParams,
    KubeSecretFrom, KubeSecretGenerate, KubeSecretGenerateParams, KubeSecretList,
    KubeSecretListParams, KubeSecretSet, KubeSecretSetParams, KubeSecretSlot,
};
use hlctrl_priv::proto::stream::StreamIn;
use hlctrl_priv::proto::types::Mutated;

use super::write::Cluster;
use super::{Scope, role_on};
use crate::caller::{CallerRole, TenantAllowance};
use crate::error::{HlError, Result};
use crate::files::model::{SecretEntry, mode_string, mtime_secs};
use crate::files::secrets::{SecretAlphabet, SecretBytes, SecretTarget};
use crate::priv_client::{StreamBuffers, WriteConn};
use crate::resolver::OpRef;
use crate::resolver::op_cli::OpResolver;
use crate::resolver::transform::SecretTransform;

/// What the `secrets/` of an application holds.
#[derive(Debug, Clone)]
pub struct AppSecrets {
    pub node: String,
    pub app: KubeApp,
    /// The application's directory on the node.
    pub dir: String,
    /// The namespace its kustomization puts every object in, when it names
    /// one. It always does for an application a tenant reaches.
    pub namespace: Option<String>,
    pub entries: Vec<SecretInfo>,
}

impl AppSecrets {
    fn path(&self, name: &str) -> String {
        format!("{}/secrets/{name}", self.dir)
    }

    /// The fields of every answer about a secret of it.
    fn body(&self, target: &SecretTarget<'_>) -> Value {
        let mut v = json!({
            "node": self.node, "app": self.app, "name": target.name,
            "path": self.path(target.name),
        });
        if let Some(ns) = &self.namespace {
            v["namespace"] = json!(ns);
        }
        if let Some(k) = target.key {
            v["key"] = json!(k.as_str());
        }
        v
    }

    /// The changelog subject: the path, with the key. Never a value.
    pub fn subject(&self, target: &SecretTarget<'_>) -> String {
        match target.key {
            Some(k) => format!("{} (key {k})", self.path(target.name)),
            None => self.path(target.name),
        }
    }

    /// The listing, as both edges give it: metadata and lengths only.
    pub fn to_value(&self) -> Value {
        let secrets: Vec<SecretEntry> = self
            .entries
            .iter()
            .cloned()
            .map(SecretEntry::from)
            .collect();
        let mut v = json!({
            "node": self.node, "app": self.app, "path": format!("{}/secrets", self.dir),
            "secrets": secrets,
        });
        if let Some(ns) = &self.namespace {
            v["namespace"] = json!(ns);
        }
        v
    }

    /// What a delete of `target` would do, and changes nothing.
    pub fn delete_preflight(&self, target: &SecretTarget<'_>) -> Value {
        let mut v = self.body(target);
        let entry = self.entries.iter().find(|e| e.name == target.name);
        v["exists"] = json!(entry.is_some());
        let mut would = "nothing";
        if let Some(e) = entry {
            v["kind"] = json!(e.kind);
            v["size"] = json!(e.size);
            would = match (target.key, &e.keys) {
                _ if e.kind == SecretKind::Other => "refuse",
                (None, _) => "remove",
                (Some(key), Some(keys)) => {
                    let keys: Vec<&str> = keys.iter().map(|k| k.key.as_str()).collect();
                    let present = keys.contains(&key.as_str());
                    v["keys"] = json!(keys);
                    v["key_present"] = json!(present);
                    if present { "remove" } else { "nothing" }
                }
                (Some(_), None) => "refuse",
            };
            if would == "refuse" {
                v["would_refuse"] = json!({
                    "message": e.keys_error.as_deref().unwrap_or("it is not a plain file"),
                });
            }
        }
        v["would"] = json!(would);
        v
    }
}

impl From<SecretInfo> for SecretEntry {
    fn from(e: SecretInfo) -> Self {
        let keys = e
            .keys
            .as_ref()
            .map(|ks| ks.iter().map(|k| k.key.clone()).collect());
        SecretEntry {
            name: e.name,
            exists: true,
            kind: e.kind,
            size: e.size,
            mtime: mtime_secs(e.mtime_ns),
            owner: e.owner.unwrap_or_else(|| e.uid.to_string()),
            group: e.group.unwrap_or_else(|| e.gid.to_string()),
            mode: mode_string(e.mode),
            value_len: e.value_len,
            keys,
            key_lengths: e.keys,
            keys_error: e.keys_error,
        }
    }
}

/// What a write left, and the snapshot taken before it.
#[derive(Debug, Clone, Serialize)]
pub struct AppSecretChange<T> {
    pub done: T,
    /// `None` when no dataset the node's policy knows holds the manifests.
    pub snapshot: Option<Vec<String>>,
}

impl AppSecretChange<SecretPutResult> {
    /// The answer of a set, a generate and a copy (`from`: the source).
    pub fn to_value(
        &self,
        at: &AppSecrets,
        target: &SecretTarget<'_>,
        from: Option<Value>,
        changelog: Value,
    ) -> Value {
        let mut v = at.body(target);
        v["created"] = json!(self.done.created);
        v["replaced"] = json!(self.done.replaced);
        v["size"] = json!(self.done.after.as_ref().map(|s| s.size));
        if let Some(from) = from {
            v["from"] = from;
        }
        self.finish(at, v, changelog)
    }
}

impl AppSecretChange<Mutated> {
    /// The answer of a delete.
    pub fn to_value(&self, at: &AppSecrets, target: &SecretTarget<'_>, changelog: Value) -> Value {
        let mut v = at.body(target);
        v["size_before"] = json!(self.done.before.as_ref().map(|s| s.size));
        if let Some(after) = &self.done.after {
            v["size"] = json!(after.size);
        }
        self.finish(at, v, changelog)
    }
}

impl<T> AppSecretChange<T> {
    fn finish(&self, at: &AppSecrets, mut v: Value, changelog: Value) -> Value {
        v["snapshot"] = json!(self.snapshot);
        v["changelog"] = changelog;
        // Until then the cluster has the old value.
        v["next"] = json!([
            {"tool": "homelab_k3s_apply", "args": {"node": at.node, "app": at.app}},
        ]);
        v
    }
}

/// What [`Cluster::app_secret_set`] writes, and from where.
pub struct AppSecretSet<'a> {
    pub target: SecretTarget<'a>,
    pub op_ref: &'a OpRef,
    pub resolver: &'a OpResolver,
    pub transform: SecretTransform,
}

fn slot(at: &AppSecrets, target: &SecretTarget<'_>) -> Result<KubeSecretSlot> {
    Ok(KubeSecretSlot {
        app: at.app.clone(),
        name: target.check()?,
        key: target.key.cloned(),
    })
}

impl Cluster<'_> {
    /// The secrets of `app` on `node`, by name and length.
    ///
    /// # Errors
    ///
    /// The helper's: `denied` (`tenant_scope`) for an application that is not
    /// known to lie in a tenant's namespaces.
    pub async fn app_secrets(&self, node: &str, app: &KubeApp) -> Result<AppSecrets> {
        let r = self
            .client(node)?
            .call::<KubeSecretList>(&KubeSecretListParams {
                role: role_on(self.scope, node)?,
                app: app.clone(),
            })
            .await?;
        Ok(AppSecrets {
            node: node.to_string(),
            app: app.clone(),
            dir: r.dir,
            namespace: r.namespace,
            entries: r.entries,
        })
    }

    /// The `pre-` snapshot of the dataset that holds the application; `None`
    /// when the manifests lie in no root of the node's policy, or the node
    /// takes none.
    async fn app_snapshot(&self, at: &AppSecrets) -> Result<Option<Vec<String>>> {
        let entry = self.inv.get(&at.node).ok_or_else(|| HlError::UnknownNode {
            node: at.node.clone(),
        })?;
        let client = self.client(&at.node)?;
        let policy = client.policy().await?;
        let Ok(dir) = policy.path_ref_str(&at.dir) else {
            return Ok(None);
        };
        let caller = match self.scope {
            Scope::Admin => CallerRole::Admin,
            Scope::Tenant(_) => CallerRole::Tenant(TenantAllowance::none()),
        };
        // An application's name may hold what a snapshot's may not.
        let slug = match hlctrl_priv::proto::types::PreOpSlug::parse(at.app.as_str()) {
            Ok(_) => at.app.as_str(),
            Err(_) => "k3s",
        };
        let mut conn = WriteConn::Calls(client);
        crate::files::snapshot::capture(&mut conn, entry, caller, &policy, slug, &dir, &dir).await
    }

    /// Write a secret of an application from a 1Password reference. An
    /// existing value is replaced.
    ///
    /// # Errors
    ///
    /// The resolver's, before anything is written; a failed snapshot; the
    /// helper's.
    pub async fn app_secret_set(
        &self,
        at: &AppSecrets,
        req: AppSecretSet<'_>,
    ) -> Result<AppSecretChange<SecretPutResult>> {
        let to = slot(at, &req.target)?;
        let value = req.transform.apply(req.resolver.fetch(req.op_ref).await?)?;
        let snapshot = self.app_snapshot(at).await?;
        let mut input = value.expose().as_bytes();
        let done = self
            .client(&at.node)?
            .call_streaming::<KubeSecretSet>(
                &KubeSecretSetParams {
                    role: role_on(self.scope, &at.node)?,
                    to,
                    value: StreamIn::for_bytes(value.expose().as_bytes()),
                },
                Some(&mut input),
                &mut StreamBuffers::default(),
            )
            .await?;
        Ok(AppSecretChange { done, snapshot })
    }

    /// Have the node draw a random secret for an application.
    ///
    /// # Errors
    ///
    /// A failed snapshot; the helper's: `conflict` (`exists`) for one with a
    /// value, without `replace`.
    pub async fn app_secret_generate(
        &self,
        at: &AppSecrets,
        target: SecretTarget<'_>,
        bytes: SecretBytes,
        alphabet: SecretAlphabet,
        replace: bool,
    ) -> Result<AppSecretChange<SecretPutResult>> {
        let to = slot(at, &target)?;
        let snapshot = self.app_snapshot(at).await?;
        let done = self
            .client(&at.node)?
            .call::<KubeSecretGenerate>(&KubeSecretGenerateParams {
                role: role_on(self.scope, &at.node)?,
                to,
                bytes,
                alphabet,
                replace,
            })
            .await?;
        Ok(AppSecretChange { done, snapshot })
    }

    /// Copy the value of `from` to a secret of an application on the same
    /// node, inside its helper.
    ///
    /// # Errors
    ///
    /// As [`app_secret_generate`](Self::app_secret_generate); `not_found` for
    /// the source; `denied` for a tenant's copy out of a compose project.
    pub async fn app_secret_copy(
        &self,
        at: &AppSecrets,
        from: KubeSecretFrom,
        target: SecretTarget<'_>,
        replace: bool,
    ) -> Result<AppSecretChange<SecretPutResult>> {
        let to = slot(at, &target)?;
        let snapshot = self.app_snapshot(at).await?;
        let done = self
            .client(&at.node)?
            .call::<KubeSecretCopy>(&KubeSecretCopyParams {
                role: role_on(self.scope, &at.node)?,
                from,
                to,
                replace,
            })
            .await?;
        Ok(AppSecretChange { done, snapshot })
    }

    /// Delete a secret of an application, or one key of an env file.
    ///
    /// # Errors
    ///
    /// A failed snapshot; the helper's: `not_found`.
    pub async fn app_secret_delete(
        &self,
        at: &AppSecrets,
        target: SecretTarget<'_>,
    ) -> Result<AppSecretChange<Mutated>> {
        let name = crate::files::secrets::delete_target(target.name, target.key)?;
        let snapshot = self.app_snapshot(at).await?;
        let done = self
            .client(&at.node)?
            .call::<KubeSecretDelete>(&KubeSecretDeleteParams {
                role: role_on(self.scope, &at.node)?,
                app: at.app.clone(),
                name,
                key: target.key.cloned(),
            })
            .await?;
        Ok(AppSecretChange { done, snapshot })
    }
}

/// The source of a copy as an application's secret.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a bad name or name/key pairing.
pub fn from_app(app: &KubeApp, from: &SecretTarget<'_>) -> Result<KubeSecretFrom> {
    Ok(KubeSecretFrom::App(KubeSecretSlot {
        app: app.clone(),
        name: from.check()?,
        key: from.key.cloned(),
    }))
}

/// The source of a copy as a compose project's secret, `project` as it was
/// resolved on the node.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a bad name or name/key pairing.
pub fn from_project(project: &str, from: &SecretTarget<'_>) -> Result<KubeSecretFrom> {
    let project = hlctrl_priv::proto::types::ProjectName::parse(project).map_err(|e| {
        HlError::InvalidInput {
            message: e.to_string(),
        }
    })?;
    Ok(KubeSecretFrom::Project(from.slot(&project, from.check()?)))
}
