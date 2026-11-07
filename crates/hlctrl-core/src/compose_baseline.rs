//! A compose project's baseline (the out-of-scope items an admin
//! established, which a tenant may keep), as the node's helper keeps it.
//!
//! - [`add`]: `compose.baseline_add`, what the server sends once its human
//!   approved new items, so the runs that follow do not ask again.

use hlctrl_priv::proto::docker_ops::{
    BASELINE_ADD_ITEMS_MAX, BaselineAddItem, BaselineAddResult, RenderItem,
};
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::types::{ProjectName, ServiceName};

use crate::error::{HlError, Result};
use crate::ssh::SshRunner;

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
    };
    for chunk in items.chunks(BASELINE_ADD_ITEMS_MAX) {
        let r = client
            .compose_baseline_add(project, &Role::Admin, chunk.to_vec())
            .await?;
        out.created |= r.created;
        out.added += r.added;
    }
    Ok(out)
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
}
