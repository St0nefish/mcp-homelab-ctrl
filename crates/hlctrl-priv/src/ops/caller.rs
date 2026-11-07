//! The caller a handler serves: the wire [`Role`] of its params, converted
//! once per handler.
//!
//! A [`Caller`] is only ever built from a decoded request ([`Caller::of`]),
//! so the only tenant scope a handler can see is the one the controller
//! asserted. Every handler that takes a `role` converts it here; what each
//! role is then allowed is decided per op.

use crate::proto::error::HelperError;
use crate::proto::role::{AllowanceFields, ProjectSet, Role, TenantRole};
use crate::proto::types::{ProjectName, ServiceName};

use super::denied;

/// The rule id a tenant refusal outside its projects carries.
pub const TENANT_SCOPE: &str = "tenant_scope";

/// Who a handler serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// The owner, as sysadmin.
    Admin,
    /// A grant token, confined to its projects and its allowance.
    Tenant(Box<TenantRole>),
}

pub use crate::proto::role::CallerKind;

impl Caller {
    /// The caller a request's `role` names.
    pub fn of(role: &Role) -> Self {
        match role {
            Role::Admin => Caller::Admin,
            Role::Tenant(t) => Caller::Tenant(t.clone()),
        }
    }

    /// The caller of an op whose params carry no role (`btrfs.usage`,
    /// `zfs.diff`, ...): served as the strictest caller there is, a tenant
    /// confined to no project with nothing allowed, so a path check made for
    /// it relaxes nothing.
    pub fn unasserted() -> Self {
        Caller::of(&Role::tenant(ProjectSet::none()))
    }

    pub fn kind(&self) -> CallerKind {
        match self {
            Caller::Admin => CallerKind::Admin,
            Caller::Tenant(_) => CallerKind::Tenant,
        }
    }

    /// Fail unless this caller may touch `project`: an admin always may, a
    /// tenant only within its projects (`denied`, rule `tenant_scope`).
    pub fn require_project(&self, project: &ProjectName) -> Result<(), HelperError> {
        match self {
            Caller::Admin => Ok(()),
            Caller::Tenant(t) if t.projects().contains(project) => Ok(()),
            Caller::Tenant(_) => Err(denied(
                TENANT_SCOPE,
                project.as_str(),
                format!("project {project} is outside this caller's projects"),
            )),
        }
    }

    /// Fail unless this caller may touch the container `target` whose
    /// compose project label (`com.docker.compose.project`) is `label`: an
    /// admin always may, a tenant only when the label names one of its
    /// projects. A container with no label, or one that is not a project
    /// name, belongs to no project a tenant holds (`denied`, rule
    /// `tenant_scope`).
    pub fn require_container_project(
        &self,
        label: Option<&str>,
        target: &str,
    ) -> Result<(), HelperError> {
        let Caller::Tenant(t) = self else {
            return Ok(());
        };
        match label.filter(|l| !l.is_empty()) {
            Some(l) if ProjectName::parse(l).is_ok_and(|p| t.projects().contains(&p)) => Ok(()),
            Some(l) => Err(denied(
                TENANT_SCOPE,
                target,
                format!(
                    "container {target} belongs to compose project {l:?}, outside this caller's projects"
                ),
            )
            .with("project", l)),
            None => Err(denied(
                TENANT_SCOPE,
                target,
                format!("container {target} belongs to no compose project this caller holds"),
            )),
        }
    }

    /// Whether an exec into (or a one-shot of) a privileged container is
    /// refused for this caller: for a tenant whose allowance lacks
    /// `exec_privileged`. An admin is never refused it.
    pub fn refuses_privileged_exec(&self) -> bool {
        match self {
            Caller::Admin => false,
            Caller::Tenant(t) => !t.allowance().exec_privileged,
        }
    }

    /// The allowance fields that apply to `service` for a tenant (`all`,
    /// then the service's own entry); `None` for an admin, who needs none.
    pub fn allowance_for(&self, service: &ServiceName) -> Option<Vec<&AllowanceFields>> {
        match self {
            Caller::Admin => None,
            Caller::Tenant(t) => Some(
                t.allowance()
                    .fields_for(service)
                    .into_iter()
                    .flatten()
                    .collect(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::ErrorKind;

    fn p(s: &str) -> ProjectName {
        ProjectName::parse(s).unwrap()
    }

    #[test]
    fn admin_may_touch_any_project() {
        let c = Caller::of(&Role::Admin);
        assert_eq!(c.kind(), CallerKind::Admin);
        assert!(c.require_project(&p("anything")).is_ok());
        assert!(
            c.allowance_for(&ServiceName::parse("web").unwrap())
                .is_none()
        );
    }

    #[test]
    fn tenant_is_confined_to_its_projects() {
        let c = Caller::of(&Role::tenant(ProjectSet::one(p("app"))));
        assert_eq!(c.kind(), CallerKind::Tenant);
        assert!(c.require_project(&p("app")).is_ok());
        let e = c.require_project(&p("other")).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Denied);
        let none = Caller::of(&Role::tenant(ProjectSet::none()));
        assert!(none.require_project(&p("app")).is_err());
        let fields = c
            .allowance_for(&ServiceName::parse("web").unwrap())
            .unwrap();
        assert!(fields.iter().all(|f| f.is_empty()));
    }

    #[test]
    fn a_tenant_touches_only_containers_of_its_projects() {
        let admin = Caller::of(&Role::Admin);
        for label in [Some("app"), Some("other"), Some(""), None] {
            assert!(admin.require_container_project(label, "c").is_ok());
        }
        let c = Caller::of(&Role::tenant(ProjectSet::one(p("app"))));
        assert!(c.require_container_project(Some("app"), "c").is_ok());
        for label in [Some("other"), Some("Not A Project"), Some(""), None] {
            let e = c.require_container_project(label, "c").unwrap_err();
            assert_eq!(e.kind, ErrorKind::Denied, "{label:?}");
            assert_eq!(e.data["rule"], TENANT_SCOPE, "{label:?}");
            assert_eq!(e.data["target"], "c", "{label:?}");
        }
    }

    #[test]
    fn privileged_exec_is_refused_only_to_a_tenant_without_the_allowance() {
        assert!(!Caller::of(&Role::Admin).refuses_privileged_exec());
        let plain = Caller::of(&Role::tenant(ProjectSet::one(p("app"))));
        assert!(plain.refuses_privileged_exec());
        let allowance = crate::proto::role::Allowance {
            exec_privileged: true,
            ..Default::default()
        };
        let allowed = Caller::of(&Role::Tenant(Box::new(TenantRole::new(
            ProjectSet::one(p("app")),
            allowance,
        ))));
        assert!(!allowed.refuses_privileged_exec());
    }
}
