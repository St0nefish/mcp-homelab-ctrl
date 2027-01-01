//! `homelab_secret_*` with `app`: the files in a k3s application's
//! `secrets/`, under the same op keys as a compose project's
//! ([`hlctrl_core::kube::secrets`]).
//!
//! A grant needs a `namespace` rule that lists the op, for the namespace the
//! application's kustomization names. The helper decides that; the call is
//! authorized here on what it answered.

use hlctrl_core::error::HlError;
use hlctrl_core::files::secrets::{SecretAlphabet, SecretBytes, SecretTarget};
use hlctrl_core::inventory::Inventory;
use hlctrl_core::kube::Scope;
use hlctrl_core::kube::secrets::{self, AppSecretSet, AppSecrets};
use hlctrl_core::kube::write::{self, Change};
use serde_json::{Value, json};

use super::{Call, InNamespaces};
use crate::HomelabServer;
use crate::approval::{Reason, config::Ask};
use crate::authz::Authorized;
use crate::principal::Principal;

/// What a secret belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place<'a> {
    Service(&'a str),
    App(&'a str),
}

impl<'a> Place<'a> {
    /// The one of the two a call named; `names` are its arguments' names.
    ///
    /// # Errors
    ///
    /// [`HlError::InvalidInput`] for both or neither.
    pub(crate) fn of(
        names: (&str, &str),
        service: Option<&'a str>,
        app: Option<&'a str>,
    ) -> Result<Self, HlError> {
        match (service, app) {
            (Some(s), None) => Ok(Self::Service(s)),
            (None, Some(a)) => Ok(Self::App(a)),
            _ => Err(HlError::InvalidInput {
                message: format!(
                    "pass either {} (a compose project) or {} (a k3s application)",
                    names.0, names.1
                ),
            }),
        }
    }
}

/// An application whose secrets a call may reach.
struct Reached {
    inv: Inventory,
    scope: Scope,
    at: AppSecrets,
    _auth: Authorized<InNamespaces>,
}

impl HomelabServer {
    async fn app_secrets(
        &self,
        principal: &Principal,
        op: &'static str,
        app: &str,
        node: Option<&str>,
    ) -> Result<Reached, HlError> {
        let name = write::app(app)?;
        let named = json!({"type": "k3s_application", "app": app, "node": node});
        let (inv, scope) = self.k3s_scope(principal, op, named, node).await?;
        let (at, auth) = {
            let cluster = self.cluster(&inv, &scope);
            let node = cluster.node(node)?;
            let at = cluster.app_secrets(&node, &name).await?;
            let namespaces: Vec<String> = at.namespace.iter().cloned().collect();
            let auth = self.authorize(principal, op, self.of_app(&node, &name, &namespaces))?;
            (at, auth)
        };
        Ok(Reached {
            inv,
            scope,
            at,
            _auth: auth,
        })
    }

    /// [`approve_k3s`](Self::approve_k3s) of a change to the secret `target`.
    async fn approve_app_secret(
        &self,
        principal: &Principal,
        tool: &str,
        op: &str,
        at: &AppSecrets,
        target: &SecretTarget<'_>,
        reasons: Vec<Reason>,
    ) -> Result<(), HlError> {
        let mut shown = json!({"node": at.node, "app": at.app, "name": target.name});
        if let Some(k) = target.key {
            shown["key"] = json!(k.as_str());
        }
        self.approve_k3s(principal, tool, op, shown, reasons).await
    }

    pub(crate) async fn app_secret_list(
        &self,
        principal: &Principal,
        app: &str,
        node: Option<&str>,
    ) -> Result<Value, HlError> {
        const OP: &str = "secret.list";
        self.enforce_policy(OP, None, None)?;
        let r = self.app_secrets(principal, OP, app, node).await?;
        Ok(r.at.to_value())
    }

    pub(crate) async fn app_secret_set(
        &self,
        principal: &Principal,
        app: &str,
        req: AppSecretSet<'_>,
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        const OP: &str = "secret.set";
        self.enforce_policy(OP, None, call.reason)?;
        let r = self.app_secrets(principal, OP, app, call.node).await?;
        let target = req.target;
        self.approve_app_secret(
            principal,
            "homelab_secret_set",
            OP,
            &r.at,
            &target,
            Vec::new(),
        )
        .await?;
        let git = self.state_git();
        let change = Change {
            op: OP,
            node: &r.at.node,
            subject: &r.at.subject(&target),
        };
        let (done, changelog) = self
            .k3s_recorder(OP, &git, &call)
            .run(
                change,
                self.cluster(&r.inv, &r.scope).app_secret_set(&r.at, req),
            )
            .await?;
        Ok(done.to_value(&r.at, &target, None, changelog))
    }

    pub(crate) async fn app_secret_generate(
        &self,
        principal: &Principal,
        app: &str,
        target: SecretTarget<'_>,
        (bytes, alphabet, replace): (SecretBytes, SecretAlphabet, bool),
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        const OP: &str = "secret.generate";
        self.enforce_policy(OP, None, call.reason)?;
        let r = self.app_secrets(principal, OP, app, call.node).await?;
        self.approve_app_secret(
            principal,
            "homelab_secret_generate",
            OP,
            &r.at,
            &target,
            Vec::new(),
        )
        .await?;
        let git = self.state_git();
        let change = Change {
            op: OP,
            node: &r.at.node,
            subject: &r.at.subject(&target),
        };
        let (done, changelog) = self
            .k3s_recorder(OP, &git, &call)
            .run(
                change,
                self.cluster(&r.inv, &r.scope)
                    .app_secret_generate(&r.at, target, bytes, alphabet, replace),
            )
            .await?;
        Ok(done.to_value(&r.at, &target, None, changelog))
    }

    /// A copy to an application: from another one, or, for an admin, out of a
    /// compose project on the same node.
    pub(crate) async fn app_secret_copy(
        &self,
        principal: &Principal,
        (place, from): (Place<'_>, SecretTarget<'_>),
        (app, target): (&str, SecretTarget<'_>),
        replace: bool,
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        const OP: &str = "secret.copy";
        self.enforce_policy(OP, None, call.reason)?;
        let r = self.app_secrets(principal, OP, app, call.node).await?;
        let (source, subject, shown) = match place {
            Place::App(a) => {
                let s = self.app_secrets(principal, OP, a, Some(&r.at.node)).await?;
                let shown = json!({"app": a, "name": from.name,
                                   "key": from.key.map(|k| k.as_str())});
                (
                    secrets::from_app(&s.at.app, &from)?,
                    s.at.subject(&from),
                    shown,
                )
            }
            Place::Service(service) => {
                if r.scope != Scope::Admin {
                    let named = json!({"type": "service", "service": service});
                    return Err(self.refuse(
                        OP,
                        named,
                        "only the owner copies a compose project's secret to a k3s application",
                    ));
                }
                let (_, p) = self
                    .secret_project_target(principal, OP, service, Some(&r.at.node))
                    .await?;
                let project = p.project().project.as_str();
                let shown = json!({"service": project, "name": from.name,
                                   "key": from.key.map(|k| k.as_str())});
                let key = from.key.map(|k| format!(" (key {k})")).unwrap_or_default();
                (
                    secrets::from_project(project, &from)?,
                    format!("project {project}: {}{key}", from.name),
                    shown,
                )
            }
        };
        self.approve_app_secret(
            principal,
            "homelab_secret_copy",
            OP,
            &r.at,
            &target,
            Vec::new(),
        )
        .await?;
        let git = self.state_git();
        let change = Change {
            op: OP,
            node: &r.at.node,
            subject: &format!("{} from {subject}", r.at.subject(&target)),
        };
        let (done, changelog) = self
            .k3s_recorder(OP, &git, &call)
            .run(
                change,
                self.cluster(&r.inv, &r.scope)
                    .app_secret_copy(&r.at, source, target, replace),
            )
            .await?;
        Ok(done.to_value(&r.at, &target, Some(shown), changelog))
    }

    pub(crate) async fn app_secret_delete(
        &self,
        principal: &Principal,
        app: &str,
        target: SecretTarget<'_>,
        preflight: bool,
        call: Call<'_>,
    ) -> Result<Value, HlError> {
        let op = if preflight {
            "secret.delete_preflight"
        } else {
            "secret.delete"
        };
        self.enforce_policy(op, None, call.reason.filter(|_| !preflight))?;
        let r = self.app_secrets(principal, op, app, call.node).await?;
        if preflight {
            return Ok(r.at.delete_preflight(&target));
        }
        let ask = self.policy.current().approval().triggers.secret_delete != Ask::Never;
        let reasons = ask.then(|| Reason::SecretDelete {
            project: app.to_string(),
            secret: match target.key {
                Some(k) => format!("{} (key {k})", target.name),
                None => target.name.to_string(),
            },
        });
        self.approve_app_secret(
            principal,
            "homelab_secret_delete",
            op,
            &r.at,
            &target,
            reasons.into_iter().collect(),
        )
        .await?;
        let git = self.state_git();
        let change = Change {
            op,
            node: &r.at.node,
            subject: &r.at.subject(&target),
        };
        let (done, changelog) = self
            .k3s_recorder(op, &git, &call)
            .run(
                change,
                self.cluster(&r.inv, &r.scope)
                    .app_secret_delete(&r.at, target),
            )
            .await?;
        Ok(done.to_value(&r.at, &target, changelog))
    }
}
