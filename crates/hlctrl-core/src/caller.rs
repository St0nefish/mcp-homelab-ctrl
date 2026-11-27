//! Who a controller-side operation runs for: the [`CallerRole`] each ingress
//! asserts, and the wire [`Role`] it becomes on a helper request.
//!
//! The two edges choose it and nothing below them does:
//!
//! - the `hlctrl` CLI is always [`CallerRole::Admin`];
//! - `hlctrl-mcp` maps an operator principal to [`CallerRole::Admin`] and a
//!   grant principal to [`CallerRole::Tenant`], never to admin. The tenant
//!   carries the allowance the server resolved for the call from the grant's
//!   rules and `server.yaml` `shared` ([`TenantAllowance`]).
//!
//! One server step asks as the admin for every caller: the node-wide secret
//! scrub of a host journal read from Loki
//! ([`crate::logs::read_host_logs`]). The server runs it on lines the ingress
//! has already authorized the caller to read; the caller's role then decides
//! only whether an incomplete scrub is served (a grant's is not).
//!
//! Every function that builds the params of a role-carrying op takes a
//! `CallerRole` (or a value that holds one, such as a resolved file), so a
//! code path that does not know its caller does not compile. There is no
//! default.
//!
//! A tenant's wire role is confined to the projects the call itself
//! concerns ([`CallerRole::role_for`]): the call's own project, both ends of
//! a `secret.copy`, or none at all for an op outside every project
//! (`zfs.*`, `btrfs.*`, a root-addressed path in no project). Its allowance
//! is the one the tenant carries; [`TenantAllowance::none`] grants nothing
//! outside those projects.

use std::sync::Arc;

use hlctrl_priv::proto::role::{Allowance, CallerKind, ProjectSet, Role, TenantRole};
use hlctrl_priv::proto::types::ProjectName;

/// The caller an operation runs for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallerRole {
    /// The owner, as sysadmin: the CLI and OAuth operator sessions.
    Admin,
    /// A grant token: confined to the projects of the call, with what its
    /// allowance admits outside them.
    Tenant(TenantAllowance),
}

/// What a tenant may use outside its projects, as the server resolved it
/// for one call. Cheap to clone: the value is shared.
///
/// Beside the wire allowance it carries, for the server's own use only,
/// when the project's trusted mode (the allowance's `trusted`) ends: the
/// helper is sent the flag alone, and a refusal's summary names the end
/// ([`crate::consulted`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TenantAllowance {
    allowance: Arc<Allowance>,
    trusted_until: Option<Arc<str>>,
}

impl TenantAllowance {
    /// Nothing allowed outside the call's projects.
    pub fn none() -> Self {
        Self::default()
    }

    /// The allowance `allowance`, as resolved for the call.
    pub fn new(allowance: Allowance) -> Self {
        Self {
            allowance: Arc::new(allowance),
            trusted_until: None,
        }
    }

    /// This allowance, its trusted mode ending at `until` (an RFC 3339
    /// timestamp; `None`: no end). Meaningful only when the allowance's
    /// `trusted` is set.
    pub fn trusted_until(mut self, until: Option<String>) -> Self {
        self.trusted_until = until.map(Arc::from);
        self
    }

    pub fn allowance(&self) -> &Allowance {
        &self.allowance
    }

    /// When the trusted mode ends, if it is on and has an end.
    pub fn trusted_end(&self) -> Option<&str> {
        self.allowance
            .trusted
            .then_some(self.trusted_until.as_deref())
            .flatten()
    }
}

impl CallerRole {
    /// Which kind of caller this is, without its scope: what the shared
    /// floor table (`hlctrl_priv::floor::refuses`) is keyed on.
    pub fn kind(&self) -> CallerKind {
        match self {
            CallerRole::Admin => CallerKind::Admin,
            CallerRole::Tenant(_) => CallerKind::Tenant,
        }
    }

    /// The wire role of a call concerning `projects`: `admin`, or a tenant
    /// confined to exactly those projects with its allowance.
    pub fn role_for<'a>(&self, projects: impl IntoIterator<Item = &'a ProjectName>) -> Role {
        match self {
            CallerRole::Admin => Role::Admin,
            CallerRole::Tenant(allowance) => {
                let mut set: Vec<ProjectName> = Vec::new();
                for p in projects {
                    if !set.contains(p) {
                        set.push(p.clone());
                    }
                }
                // At most two projects reach here (a copy's two ends), far
                // under the set's bound; an impossible overflow confines the
                // tenant to nothing rather than widening it.
                Role::Tenant(Box::new(TenantRole::new(
                    ProjectSet::try_from(set).unwrap_or_default(),
                    allowance.allowance().clone(),
                )))
            }
        }
    }

    /// The wire role of a call concerning the compose project a container
    /// label names (`com.docker.compose.project`, as discovery reports it).
    /// A label that is not a project name confines a tenant to no project.
    pub fn role_for_label(&self, project: &str) -> Role {
        match ProjectName::parse(project) {
            Ok(p) => self.role_for([&p]),
            Err(_) => self.role_outside_projects(),
        }
    }

    /// The wire role of a call concerning no project.
    pub fn role_outside_projects(&self) -> Role {
        self.role_for(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn p(s: &str) -> ProjectName {
        ProjectName::parse(s).unwrap()
    }

    #[test]
    fn admin_is_admin_whatever_the_projects() {
        assert_eq!(CallerRole::Admin.role_for([&p("app")]), Role::Admin);
        assert_eq!(CallerRole::Admin.role_outside_projects(), Role::Admin);
    }

    #[test]
    fn a_tenant_is_confined_to_the_calls_projects() {
        let r = CallerRole::Tenant(TenantAllowance::none()).role_for([&p("app")]);
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            json!({"tenant": {"projects": ["app"]}})
        );
        let both =
            CallerRole::Tenant(TenantAllowance::none()).role_for([&p("b"), &p("a"), &p("b")]);
        assert_eq!(
            serde_json::to_value(&both).unwrap(),
            json!({"tenant": {"projects": ["a", "b"]}})
        );
        let none = CallerRole::Tenant(TenantAllowance::none()).role_outside_projects();
        assert_eq!(
            serde_json::to_value(&none).unwrap(),
            json!({"tenant": {"projects": []}})
        );
        assert_eq!(
            CallerRole::Tenant(TenantAllowance::none()).role_for_label("app"),
            CallerRole::Tenant(TenantAllowance::none()).role_for([&p("app")])
        );
        assert_eq!(
            CallerRole::Tenant(TenantAllowance::none()).role_for_label("Not A Project"),
            none
        );
        assert_eq!(CallerRole::Admin.role_for_label("app"), Role::Admin);
    }

    #[test]
    fn a_tenant_carries_its_allowance() {
        let mut a = Allowance::all(hlctrl_priv::proto::role::AllowanceFields {
            networks: vec![hlctrl_priv::proto::role::NetworkName::parse("net-traefik").unwrap()],
            ..Default::default()
        });
        a.exec_privileged = true;
        let r = CallerRole::Tenant(TenantAllowance::new(a)).role_for([&p("app")]);
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            json!({"tenant": {"projects": ["app"], "allowance": {
                "entries": [{"fields": {"networks": ["net-traefik"]}}],
                "exec_privileged": true}}})
        );
    }
}
