//! A compose project's baseline: the ceiling of out-of-scope items an admin
//! established, which a tenant may work up to, as the node's helper keeps it.
//!
//! - [`baseline`]: `compose.baseline`, the record (or, with none, what
//!   seeding it from the containers would record), for `homelab_compose_baseline`
//!   and `hlctrl compose-baseline`. A read: it never writes the record.
//! - [`set`], [`add_item`] and [`remove`]: `compose.baseline_set`, `_add` and
//!   `_remove`, the admin's own changes (`homelab_compose_baseline_set`,
//!   `_add`, `_remove` and the `hlctrl compose-baseline-*` commands). Each
//!   returns a [`BaselineChanged`]: what the record gained and lost, per
//!   service, with the node and the call's reason.
//! - [`forget`]: `compose.baseline_forget`, the admin's deletion of the whole
//!   record of a project that no longer exists (a teardown's last step, and
//!   `homelab_compose_baseline_remove` on a project that is gone).
//! - [`add`]: `compose.baseline_add` with the render items an admin approved,
//!   what the server sends once its human approved new items, so the runs
//!   that follow do not ask again.

use hlctrl_priv::baseline::item::{Item, is_project_item};
use hlctrl_priv::proto::docker_ops::{
    BASELINE_ADD_ITEMS_MAX, BaselineAddItem, BaselineAddResult, BaselineChange, BaselineParams,
    BaselineView, ComposeBaseline, RenderItem,
};
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::types::{LockName, ProjectName, ServiceName};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{HlError, Result};
use crate::ssh::SshRunner;

/// `project`'s baseline on the node at `host`, read for `role` (a tenant
/// only for one of its own projects; the helper confines it).
///
/// # Errors
///
/// The helper's error as it came: `not_found` for a project it does not
/// define, `denied` for a tenant outside its projects, `conflict`
/// (`baseline_unreadable`) for a record it cannot read.
pub async fn baseline(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    project: &ProjectName,
    role: Role,
) -> Result<BaselineView> {
    runner
        .priv_client(host, user)
        .call::<ComposeBaseline>(&BaselineParams {
            project: project.clone(),
            role,
        })
        .await
}

/// Add `items` (render items an admin approved) to `project`'s baseline on
/// the node at `host`, for the admin, in calls of at most
/// [`BASELINE_ADD_ITEMS_MAX`]: the summed result (`created` when the first
/// call created the record). No items is no call.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for an item whose service is not a valid
/// service name (nothing is sent); the helper's error as it came.
pub async fn add(
    runner: &dyn SshRunner,
    host: &str,
    user: &str,
    project: &ProjectName,
    items: &[RenderItem],
) -> Result<BaselineAddResult> {
    let items = items
        .iter()
        .map(|i| {
            let service = i
                .service
                .as_deref()
                .map(ServiceName::parse)
                .transpose()
                .map_err(|e| HlError::InvalidInput {
                    message: format!("baseline item service: {e}"),
                })?;
            Ok(BaselineAddItem {
                service,
                item: i.item.clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let client = runner.priv_client(host, user);
    let mut out = BaselineAddResult {
        created: false,
        added: 0,
        changes: Vec::new(),
        plan: String::new(),
    };
    for chunk in items.chunks(BASELINE_ADD_ITEMS_MAX) {
        let r = client
            .compose_baseline_add(project, &Role::Admin, chunk.to_vec(), false, None)
            .await?;
        out.created |= r.created;
        out.added += r.added;
        out.changes.extend(r.changes);
    }
    Ok(out)
}

/// One change to a project's baseline as a tool or the CLI reports it: what
/// the helper recorded ([`BaselineChange`]) with the node it was made on and
/// the call's reason. The unit a history of the baseline is kept in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineChangeRecord {
    pub node: String,
    /// The call's `reason`, when it gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(flatten)]
    pub change: BaselineChange,
}

/// What a baseline-changing call did: whether it created the record, and its
/// [`BaselineChangeRecord`]s (none when the record already was as asked).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineChanged {
    pub node: String,
    pub project: String,
    pub created: bool,
    pub changes: Vec<BaselineChangeRecord>,
    /// The helper's digest of everything the call writes (not part of a
    /// tool's or the CLI's output): a [`Run::DryRun`]'s is what
    /// [`Run::Expect`] passes back.
    #[serde(skip)]
    pub plan: String,
}

impl BaselineChanged {
    /// `changes` as made on `node` for `project`, each with the call's
    /// `reason`.
    pub fn new(
        node: &str,
        project: &ProjectName,
        reason: Option<&str>,
        created: bool,
        changes: Vec<BaselineChange>,
        plan: String,
    ) -> Self {
        Self {
            node: node.to_string(),
            project: project.as_str().to_string(),
            created,
            plan,
            changes: changes
                .into_iter()
                .map(|change| BaselineChangeRecord {
                    node: node.to_string(),
                    reason: reason.map(str::to_string),
                    change,
                })
                .collect(),
        }
    }
}

/// An item as `compose.baseline` reports it, read from its JSON: the `kind`
/// tag and the fields of that kind. Fails closed: a member the kind does not
/// have is refused rather than dropped, so the item that is removed or added
/// is exactly the one written.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for JSON that is no item, or that names a
/// member its kind has no use for.
pub fn parse_item(v: &Value) -> Result<Item> {
    let bad = |why: String| HlError::InvalidInput {
        message: format!("item: {why}"),
    };
    let item: Item = serde_json::from_value(v.clone()).map_err(|e| bad(e.to_string()))?;
    // What the item serializes back to must be what was written (an absent
    // optional member is the same as a null one).
    let mut wanted = v.clone();
    if let Value::Object(m) = &mut wanted {
        m.retain(|_, x| !x.is_null());
    }
    if serde_json::to_value(&item).map_err(|e| bad(e.to_string()))? != wanted {
        return Err(bad(
            "it has a member its kind does not take; write the item as \
             `homelab_compose_baseline` reports it"
                .to_string(),
        ));
    }
    Ok(item)
}

/// The compose service an item is under, for `homelab_compose_baseline_add`
/// and `_remove` and their CLI twins: none for a project item (network or
/// volume definition, include, top-level key), else `compose_service` or, when
/// it is not given, `locator` (the service name the call locates the project
/// by). Both edges call this, so both refuse alike.
///
/// # Errors
///
/// [`HlError::InvalidInput`] for a project item with a `compose_service` (it
/// belongs to no service), or a service name that is not one.
pub fn item_scope(
    locator: &str,
    compose_service: Option<&str>,
    item: &Item,
) -> Result<Option<ServiceName>> {
    let name = if is_project_item(item) {
        if compose_service.is_some() {
            return Err(HlError::InvalidInput {
                message: "compose_service (the CLI's --compose-service): a project item (a \
                          network or volume definition, an include, a top-level key) \
                          belongs to no service; leave compose_service out"
                    .to_string(),
            });
        }
        None
    } else {
        Some(compose_service.unwrap_or(locator))
    };
    name.map(|s| {
        ServiceName::parse(s).map_err(|e| HlError::InvalidInput {
            message: format!("compose_service (the CLI's --compose-service) {s:?}: {e}"),
        })
    })
    .transpose()
}

/// [`parse_item`] of JSON text.
///
/// # Errors
///
/// As [`parse_item`], and for text that is no JSON.
pub fn parse_item_text(text: &str) -> Result<Item> {
    let v: Value = serde_json::from_str(text).map_err(|e| HlError::InvalidInput {
        message: format!("item: not JSON: {e}"),
    })?;
    parse_item(&v)
}

/// Where a baseline-changing call lands and for whom: the node (named, and
/// reached at `host` as `user`), the project, the role (the admin's; the
/// helper refuses a tenant) and the call's reason, which every
/// [`BaselineChangeRecord`] carries.
#[derive(Clone, Copy)]
pub struct ChangeTarget<'a> {
    pub runner: &'a dyn SshRunner,
    pub node: &'a str,
    pub host: &'a str,
    pub user: &'a str,
    pub project: &'a ProjectName,
    pub role: &'a Role,
    pub reason: Option<&'a str>,
}

impl ChangeTarget<'_> {
    fn client(&self) -> crate::priv_client::PrivClient {
        self.runner.priv_client(self.host, self.user)
    }

    fn changed(
        &self,
        created: bool,
        changes: Vec<BaselineChange>,
        plan: String,
    ) -> BaselineChanged {
        BaselineChanged::new(self.node, self.project, self.reason, created, changes, plan)
    }
}

/// How a baseline change is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Run<'a> {
    /// Report what it would change (and the plan of it) and write nothing.
    DryRun,
    /// Write it.
    Apply,
    /// Write it only if the helper, recomputing under the project's lock,
    /// reaches this plan: the one a `DryRun` reported and a human approved.
    /// Otherwise nothing is written and the helper answers `conflict` (reason
    /// `changed`): the compose files or the record changed since the preview.
    Expect(&'a str),
}

impl<'a> Run<'a> {
    /// The helper's `dry_run` and `expect` for this mode.
    fn params(self) -> (bool, Option<&'a str>) {
        match self {
            Run::DryRun => (true, None),
            Run::Apply => (false, None),
            Run::Expect(plan) => (false, Some(plan)),
        }
    }
}

/// Make `service`'s rendered definition its ceiling in the project's baseline
/// (`compose.baseline_set`). With [`Run::DryRun`], report what it would change
/// and write nothing; with [`Run::Expect`], write it only if it is the plan a
/// preview reported.
///
/// # Errors
///
/// The helper's error as it came: `denied` (rule `admin_only`), `not_found`
/// for a project or service it does not define, `validation_failed` for a
/// project that does not render, `locked`.
pub async fn set(
    t: &ChangeTarget<'_>,
    service: &ServiceName,
    run: Run<'_>,
) -> Result<BaselineChanged> {
    let (dry_run, expect) = run.params();
    let r = t
        .client()
        .compose_baseline_set(t.project, t.role, service, dry_run, expect)
        .await?;
    Ok(t.changed(r.created, r.changes, r.plan))
}

/// Drop `item` from `service`'s entry (`None`: the project items) of the
/// project's baseline (`compose.baseline_remove`). With [`Run::DryRun`], report
/// what it would change and write nothing; with [`Run::Expect`], write it only
/// if it is the plan a preview reported.
///
/// # Errors
///
/// The helper's error as it came: `denied` (rule `admin_only`), `schema` for
/// an item that does not fit its scope, `not_found` when the record holds
/// exactly no such item, `locked`.
pub async fn remove(
    t: &ChangeTarget<'_>,
    service: Option<&ServiceName>,
    item: Item,
    run: Run<'_>,
) -> Result<BaselineChanged> {
    let (dry_run, expect) = run.params();
    let r = t
        .client()
        .compose_baseline_remove(t.project, t.role, service, item, dry_run, expect)
        .await?;
    Ok(t.changed(r.created, r.changes, r.plan))
}

/// The refusal of `compose-baseline-remove` with an item for a project that
/// no longer exists on `node` (`invalid_input`): there is nothing to drop it
/// from, and the project's whole record is forgotten by leaving the item out.
pub fn item_for_gone_project(node: &str) -> HlError {
    HlError::InvalidInput {
        message: format!(
            "the project no longer exists on {node}; omit item to forget its baseline record"
        ),
    }
}

/// The refusal of `compose-baseline-remove` without an item for the project
/// `project` that still exists on `node` (`invalid_input`): only the record
/// of a project that is gone is forgotten whole.
pub fn item_for_existing_project(project: &str, node: &str) -> HlError {
    HlError::InvalidInput {
        message: format!(
            "project {project} exists on {node}: `item` is required to drop an item from its \
             baseline; only the record of a project that no longer exists is forgotten \
             without one"
        ),
    }
}

/// The project a locator that matched nothing on `node` names, for forgetting
/// its record.
///
/// # Errors
///
/// [`HlError::InvalidInput`] when it is no project name (then nothing could
/// hold a record under it).
pub fn gone_project(locator: &str, node: &str) -> Result<ProjectName> {
    ProjectName::parse(locator).map_err(|e| HlError::InvalidInput {
        message: format!("nothing matches {locator:?} on {node}, and it is no project name ({e})"),
    })
}

/// What forgetting a project's baseline record did, as a tool or the CLI
/// reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineForgotten {
    pub node: String,
    pub project: String,
    /// A record existed and was deleted; `false` when the node held none.
    pub removed: bool,
}

/// Delete the whole baseline record of `t.project`, a project that no longer
/// exists, on the node (`compose.baseline_forget`), for the admin. `dir` is
/// the lock unit (the top-level directory name) the project lived in when a
/// teardown just destroyed it ([`crate::lifecycle`]); `None` is an orphan
/// record, for which the helper first proves the project absent.
///
/// # Errors
///
/// The helper's error as it came: `denied` (rule `admin_only`), `conflict`
/// (reason `project_exists`) for an orphan whose project still exists,
/// `locked`.
pub async fn forget(t: &ChangeTarget<'_>, dir: Option<&LockName>) -> Result<BaselineForgotten> {
    let r = t
        .client()
        .compose_baseline_forget(t.project, t.role, dir)
        .await?;
    Ok(BaselineForgotten {
        node: t.node.to_string(),
        project: t.project.as_str().to_string(),
        removed: r.removed,
    })
}

/// Add one `item` to `service`'s entry (`None`: the project items) of the
/// project's baseline as the admin's own change (`compose.baseline_add`).
/// With [`Run::DryRun`], report what it would change and write nothing; with
/// [`Run::Expect`], write it only if it is the plan a preview reported.
///
/// # Errors
///
/// The helper's error as it came: `denied` (rule `admin_only`), `schema` for
/// an item that does not fit its scope, `not_found` for a project or
/// service it does not define, `validation_failed`, `locked`.
pub async fn add_item(
    t: &ChangeTarget<'_>,
    service: Option<&ServiceName>,
    item: Item,
    run: Run<'_>,
) -> Result<BaselineChanged> {
    let (dry_run, expect) = run.params();
    let r = t
        .client()
        .compose_baseline_add(
            t.project,
            t.role,
            vec![BaselineAddItem {
                service: service.cloned(),
                item,
            }],
            dry_run,
            expect,
        )
        .await?;
    Ok(t.changed(r.created, r.changes, r.plan))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::priv_client::testing::FakeHelper;
    use hlctrl_priv::baseline::item::Item;
    use hlctrl_priv::proto::Method;
    use hlctrl_priv::proto::docker_ops::ItemStatus;

    fn net(service: Option<&str>, name: &str) -> RenderItem {
        RenderItem {
            service: service.map(str::to_string),
            item: Item::Network { name: name.into() },
            elevated: false,
            rule: "network:external".into(),
            status: ItemStatus::New,
        }
    }

    /// The compose service of an item: a service item's is `compose_service`
    /// or the locator, a project item has none and refuses one given.
    #[test]
    fn item_scope_is_the_services_for_a_service_item_and_none_for_a_project_item() {
        let cap = Item::Cap {
            name: "NET_RAW".into(),
        };
        let network = Item::Include {
            path: "/srv/x.yml".into(),
        };
        let name = |s: Option<ServiceName>| s.map(|s| s.as_str().to_string());
        assert_eq!(
            name(item_scope("myapp", None, &cap).unwrap()).as_deref(),
            Some("myapp")
        );
        assert_eq!(
            name(item_scope("myapp", Some("web"), &cap).unwrap()).as_deref(),
            Some("web")
        );
        assert_eq!(item_scope("myapp", None, &network).unwrap(), None);
        let e = item_scope("myapp", Some("web"), &network).unwrap_err();
        assert!(
            matches!(&e, HlError::InvalidInput { message } if message.contains("compose_service")),
            "{e}"
        );
        assert!(matches!(
            item_scope("myapp", Some("bad name!"), &cap),
            Err(HlError::InvalidInput { .. })
        ));
    }

    /// `compose.baseline` is asked for the project with the caller's role,
    /// and its view comes back whole.
    #[tokio::test]
    async fn baseline_reads_the_view_for_the_role() {
        use hlctrl_priv::proto::docker_ops::{
            BaselineItemView, BaselineOrigin, BaselineServiceView, BaselineView,
        };
        let h = FakeHelper::new();
        let view = BaselineView {
            exists: true,
            origin: BaselineOrigin::AdminRun,
            updated: Some("2026-11-07T00:00:00Z".into()),
            project_items: vec![],
            services: [(
                "web".to_string(),
                BaselineServiceView {
                    definition_digest: None,
                    built: false,
                    items: vec![BaselineItemView {
                        item: Item::Network {
                            name: "net-ext".into(),
                        },
                        elevated: false,
                    }],
                },
            )]
            .into(),
        };
        let v = view.clone();
        h.on::<ComposeBaseline, _>(move |_| Ok(v.clone()));
        let project = ProjectName::parse("myapp").unwrap();
        let got = baseline(&h, "host", "hlctrl", &project, Role::Admin)
            .await
            .unwrap();
        assert_eq!(got, view);
        let calls = h.calls_of(Method::ComposeBaseline);
        assert_eq!(calls[0].params["project"], "myapp");
        assert_eq!(calls[0].params["role"], "admin");
    }

    /// The items go to `compose.baseline_add` for the admin, split at the
    /// op's cap; none sends nothing.
    #[tokio::test]
    async fn add_sends_the_items_for_the_admin_in_capped_calls() {
        let h = FakeHelper::new();
        h.with_baseline_add();
        let project = ProjectName::parse("myapp").unwrap();
        let r = add(&h, "host", "hlctrl", &project, &[]).await.unwrap();
        assert_eq!(r.added, 0);
        assert!(h.calls_of(Method::ComposeBaselineAdd).is_empty());
        let items: Vec<RenderItem> = (0..BASELINE_ADD_ITEMS_MAX + 1)
            .map(|n| net(Some("web"), &format!("net-{n}")))
            .chain([net(None, "proj")])
            .collect();
        let r = add(&h, "host", "hlctrl", &project, &items).await.unwrap();
        assert_eq!(r.added, items.len());
        let calls = h.calls_of(Method::ComposeBaselineAdd);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].params["role"], "admin");
        assert_eq!(calls[0].params["project"], "myapp");
        assert_eq!(calls[0].params["items"][0]["service"], "web");
        assert_eq!(calls[1].params["items"][1].get("service"), None);
    }

    fn change(service: Option<&str>, added: Vec<Item>, removed: Vec<Item>) -> BaselineChange {
        use hlctrl_priv::proto::docker_ops::BaselineItemView;
        let view = |item: Item| BaselineItemView {
            elevated: matches!(item, Item::Privileged),
            item,
        };
        BaselineChange {
            project: ProjectName::parse("myapp").unwrap(),
            service: service.map(str::to_string),
            added: added.into_iter().map(view).collect(),
            removed: removed.into_iter().map(view).collect(),
            repinned: false,
            seeded: false,
        }
    }

    /// An item is read as the view reports it, and nothing else: a member
    /// its kind does not take, an unknown kind or text that is no item is
    /// refused, never trimmed to something that parses.
    #[test]
    fn parse_item_reads_what_the_view_reports_and_fails_closed() {
        use serde_json::json;
        assert_eq!(
            parse_item(&json!({"kind": "cap", "name": "SYS_ADMIN"})).unwrap(),
            Item::Cap {
                name: "SYS_ADMIN".into()
            }
        );
        assert_eq!(
            parse_item(&json!({"kind": "bind", "source": "/srv/a", "rw": true})).unwrap(),
            Item::Bind {
                source: "/srv/a".into(),
                rw: true
            }
        );
        assert_eq!(
            parse_item(&json!({"kind": "gpu", "runtime": null})).unwrap(),
            Item::Gpu { runtime: None }
        );
        assert_eq!(
            parse_item_text(r#"{"kind":"privileged"}"#).unwrap(),
            Item::Privileged
        );
        for bad in [
            json!({"kind": "cap", "name": "SYS_ADMIN", "rw": true}),
            json!({"kind": "privileged", "extra": 1}),
            json!({"kind": "nope"}),
            json!({"kind": "bind", "source": "/srv/a"}),
            json!("privileged"),
            json!(null),
            json!([]),
        ] {
            assert!(
                matches!(parse_item(&bad), Err(HlError::InvalidInput { .. })),
                "{bad}"
            );
        }
        assert!(matches!(
            parse_item_text("{not json"),
            Err(HlError::InvalidInput { .. })
        ));
    }

    /// `set` asks `compose.baseline_set` for the project, role and service,
    /// and reports the helper's changes with the node and the reason; a
    /// tenant role is `denied` (rule `admin_only`) and nothing is reported.
    #[tokio::test]
    async fn set_reports_the_changes_with_node_and_reason() {
        let h = FakeHelper::new();
        h.with_baseline_set(vec![change(
            Some("web"),
            vec![Item::Privileged],
            vec![Item::Cap {
                name: "NET_RAW".into(),
            }],
        )]);
        let project = ProjectName::parse("myapp").unwrap();
        let web = ServiceName::parse("web").unwrap();
        let t = ChangeTarget {
            runner: &h,
            node: "box4",
            host: "host",
            user: "hlctrl",
            project: &project,
            role: &Role::Admin,
            reason: Some("re-pin after the env change"),
        };
        let got = set(&t, &web, Run::Apply).await.unwrap();
        assert_eq!((got.node.as_str(), got.project.as_str()), ("box4", "myapp"));
        assert!(!got.created);
        assert_eq!(got.changes.len(), 1);
        let c = &got.changes[0];
        assert_eq!(c.node, "box4");
        assert_eq!(c.reason.as_deref(), Some("re-pin after the env change"));
        assert_eq!(c.change.service.as_deref(), Some("web"));
        assert!(c.change.added[0].elevated);
        let json = serde_json::to_value(c).unwrap();
        assert_eq!(json["node"], "box4");
        assert_eq!(json["project"], "myapp");
        assert_eq!(json["service"], "web");
        assert_eq!(json["added"][0]["item"]["kind"], "privileged");
        assert_eq!(json["removed"][0]["item"]["name"], "NET_RAW");
        let calls = h.calls_of(Method::ComposeBaselineSet);
        assert_eq!(calls[0].params["project"], "myapp");
        assert_eq!(calls[0].params["service"], "web");
        assert_eq!(calls[0].params["role"], "admin");
        assert_eq!(calls[0].params.get("dry_run"), None);

        // A preview is asked with `dry_run`.
        set(&t, &web, Run::DryRun).await.unwrap();
        assert_eq!(
            h.calls_of(Method::ComposeBaselineSet)[1].params["dry_run"],
            true
        );

        let tenant = Role::tenant(hlctrl_priv::proto::role::ProjectSet::one(project.clone()));
        let as_tenant = ChangeTarget {
            role: &tenant,
            reason: None,
            ..t
        };
        match set(&as_tenant, &web, Run::Apply).await.unwrap_err() {
            HlError::Denied { data, .. } => assert_eq!(data["rule"], "admin_only"),
            other => panic!("expected Denied; got {other:?}"),
        }
    }

    /// `forget` asks `compose.baseline_forget` for the project, the role and the
    /// directory's lock unit (none for an orphan record) and reports whether a
    /// record was removed with the node; a tenant role is `denied` (rule
    /// `admin_only`). The gone-project refusals and the locator's name are
    /// the edges' shared words.
    #[tokio::test]
    async fn forget_sends_the_project_and_dir_and_a_tenant_is_denied() {
        let h = FakeHelper::new();
        h.with_baseline_forget();
        let project = ProjectName::parse("myapp").unwrap();
        let t = ChangeTarget {
            runner: &h,
            node: "box4",
            host: "host",
            user: "hlctrl",
            project: &project,
            role: &Role::Admin,
            reason: Some("torn down"),
        };
        let dir = LockName::parse("MyApp").unwrap();
        let got = forget(&t, Some(&dir)).await.unwrap();
        assert_eq!(
            (got.node.as_str(), got.project.as_str(), got.removed),
            ("box4", "myapp", true)
        );
        let again = forget(&t, None).await.unwrap();
        assert!(
            !again.removed,
            "a record already forgotten is not removed again"
        );
        let calls = h.calls_of(Method::ComposeBaselineForget);
        assert_eq!(calls[0].params["project"], "myapp");
        assert_eq!(calls[0].params["role"], "admin");
        assert_eq!(calls[0].params["dir"], "MyApp");
        assert_eq!(calls[1].params.get("dir"), None);

        let tenant = Role::tenant(hlctrl_priv::proto::role::ProjectSet::one(project.clone()));
        let as_tenant = ChangeTarget {
            role: &tenant,
            reason: None,
            ..t
        };
        match forget(&as_tenant, None).await.unwrap_err() {
            HlError::Denied { data, .. } => assert_eq!(data["rule"], "admin_only"),
            other => panic!("expected Denied; got {other:?}"),
        }

        assert!(matches!(
            item_for_gone_project("box4"),
            HlError::InvalidInput { message } if message.contains("omit item")
        ));
        assert!(matches!(
            item_for_existing_project("myapp", "box4"),
            HlError::InvalidInput { message } if message.contains("exists on box4")
        ));
        assert_eq!(gone_project("myapp", "box4").unwrap(), project);
        assert!(matches!(
            gone_project("My App", "box4"),
            Err(HlError::InvalidInput { .. })
        ));
    }

    /// `remove` and `add_item` send the item exactly, for a service or for
    /// the project, and a tenant role is `denied`.
    #[tokio::test]
    async fn remove_and_add_item_send_the_item_for_a_service_or_the_project() {
        let h = FakeHelper::new();
        h.with_baseline_remove();
        h.with_baseline_add();
        let project = ProjectName::parse("myapp").unwrap();
        let web = ServiceName::parse("web").unwrap();
        let inc = Item::Include {
            path: "/srv/x.yml".into(),
        };
        let t = ChangeTarget {
            runner: &h,
            node: "box4",
            host: "host",
            user: "hlctrl",
            project: &project,
            role: &Role::Admin,
            reason: None,
        };
        let got = remove(&t, Some(&web), Item::Privileged, Run::Apply)
            .await
            .unwrap();
        assert_eq!(got.changes[0].change.removed[0].item, Item::Privileged);
        assert_eq!(got.changes[0].reason, None);
        let got = remove(&t, None, inc.clone(), Run::DryRun).await.unwrap();
        assert_eq!(got.changes[0].change.service, None);
        let calls = h.calls_of(Method::ComposeBaselineRemove);
        assert_eq!(calls[0].params["service"], "web");
        assert_eq!(
            calls[0].params["item"],
            serde_json::json!({"kind": "privileged"})
        );
        assert_eq!(calls[1].params.get("service"), None);
        assert_eq!(calls[1].params["item"]["path"], "/srv/x.yml");
        assert_eq!(calls[1].params["dry_run"], true);

        let with_reason = ChangeTarget {
            reason: Some("owner asked"),
            ..t
        };
        let got = add_item(&with_reason, Some(&web), Item::Privileged, Run::Apply)
            .await
            .unwrap();
        assert_eq!(got.changes[0].change.added[0].item, Item::Privileged);
        assert_eq!(got.changes[0].reason.as_deref(), Some("owner asked"));
        assert_eq!(h.calls_of(Method::ComposeBaselineAdd).len(), 1);

        let tenant = Role::tenant(hlctrl_priv::proto::role::ProjectSet::one(project.clone()));
        let as_tenant = ChangeTarget { role: &tenant, ..t };
        for err in [
            remove(&as_tenant, Some(&web), Item::Privileged, Run::Apply)
                .await
                .unwrap_err(),
            add_item(&as_tenant, Some(&web), Item::Privileged, Run::Apply)
                .await
                .unwrap_err(),
        ] {
            assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
        }
    }
}
