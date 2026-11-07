//! Which items of a compose render an admin is asked about: `server.yaml`
//! `approval.triggers` applied to the render's items (`compose.config`).
//!
//! Only an item nothing admits yet is a candidate: status `new`, so an item
//! the project's baseline holds or the `shared` set would admit
//! (`in_shared`) is not asked about. The one exception is
//! `new_network: any`, which also asks about a shared network.
//!
//! - `elevated: true` (the helper's `baseline::item::elevated`, the one
//!   definition) goes to `elevated`, whatever its kind;
//! - a network attachment goes to `new_network`: `unshared` asks for one the
//!   shared set does not name, `any` for every one, `never` for none;
//! - a bind goes to `new_bind`: `outside_project` asks for a source outside
//!   the project directory (by path component), `any` for every one;
//! - everything else goes to `other`.

use hlctrl_priv::baseline::item::Item;
use hlctrl_priv::path::NormPath;
use hlctrl_priv::proto::docker_ops::{ItemStatus, RenderItem};

use super::config::{Ask, BindTrigger, NetworkTrigger, Triggers};

/// Whether `path` is `dir` or beneath it, by normalized path component. A
/// path or a directory that does not parse is not beneath: it asks.
fn beneath(path: &str, dir: &str) -> bool {
    match (NormPath::parse(path), NormPath::parse(dir)) {
        (Ok(p), Ok(d)) => p.components().starts_with(d.components()),
        _ => false,
    }
}

/// Whether some new bind would need the project directory to decide
/// (`new_bind: outside_project`), so a caller that must look the directory
/// up only does so then.
pub fn needs_project_dir(items: &[RenderItem], t: &Triggers) -> bool {
    t.new_bind == BindTrigger::OutsideProject
        && items
            .iter()
            .any(|i| i.status == ItemStatus::New && matches!(i.item, Item::Bind { .. }))
}

/// The items of `items` a trigger of `t` fires for, in report order.
/// `project_dir` is the project's directory on the node; `None` when not
/// known, and every bind then counts as outside it.
pub fn evaluate(items: &[RenderItem], t: &Triggers, project_dir: Option<&str>) -> Vec<RenderItem> {
    items
        .iter()
        .filter(|i| fires(i, t, project_dir))
        .cloned()
        .collect()
}

fn fires(i: &RenderItem, t: &Triggers, project_dir: Option<&str>) -> bool {
    let shared_network = i.status == ItemStatus::InShared && matches!(i.item, Item::Network { .. });
    if i.status != ItemStatus::New && !(shared_network && t.new_network == NetworkTrigger::Any) {
        return false;
    }
    if i.elevated {
        return t.elevated == Ask::Ask;
    }
    match &i.item {
        Item::Network { .. } => match t.new_network {
            NetworkTrigger::Unshared => i.status == ItemStatus::New,
            NetworkTrigger::Any => true,
            NetworkTrigger::Never => false,
        },
        Item::Bind { source, .. } => match t.new_bind {
            BindTrigger::OutsideProject => !project_dir.is_some_and(|d| beneath(source, d)),
            BindTrigger::Any => true,
            BindTrigger::Never => false,
        },
        _ => t.other == Ask::Ask,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn it(item: Item, elevated: bool, status: ItemStatus) -> RenderItem {
        RenderItem {
            service: Some("web".into()),
            item,
            elevated,
            rule: "r".into(),
            status,
        }
    }

    fn net(name: &str, status: ItemStatus) -> RenderItem {
        it(Item::Network { name: name.into() }, false, status)
    }

    fn bind(source: &str) -> RenderItem {
        it(
            Item::Bind {
                source: source.into(),
                rw: true,
            },
            false,
            ItemStatus::New,
        )
    }

    fn fired(items: &[RenderItem], t: &Triggers, dir: Option<&str>) -> usize {
        evaluate(items, t, dir).len()
    }

    /// Every network setting against a new, a shared and a baseline network.
    #[test]
    fn new_network_settings() {
        let items = [
            net("ext", ItemStatus::New),
            net("traefik", ItemStatus::InShared),
            net("old", ItemStatus::InBaseline),
        ];
        let with = |n| Triggers {
            new_network: n,
            ..Triggers::default()
        };
        assert_eq!(
            evaluate(&items, &with(NetworkTrigger::Unshared), None),
            [items[0].clone()]
        );
        assert_eq!(fired(&items, &with(NetworkTrigger::Any), None), 2);
        assert_eq!(fired(&items, &with(NetworkTrigger::Never), None), 0);
    }

    /// Every bind setting, inside and outside the project directory; an
    /// unknown directory asks.
    #[test]
    fn new_bind_settings() {
        let items = [bind("/srv/apps/myapp/data"), bind("/srv/media")];
        let with = |b| Triggers {
            new_bind: b,
            ..Triggers::default()
        };
        let dir = Some("/srv/apps/myapp");
        assert_eq!(
            evaluate(&items, &with(BindTrigger::OutsideProject), dir),
            [items[1].clone()]
        );
        assert_eq!(
            fired(
                &items,
                &with(BindTrigger::OutsideProject),
                Some("/srv/apps/my")
            ),
            2,
            "by component, not by string prefix"
        );
        assert_eq!(fired(&items, &with(BindTrigger::OutsideProject), None), 2);
        assert_eq!(fired(&items, &with(BindTrigger::Any), dir), 2);
        assert_eq!(fired(&items, &with(BindTrigger::Never), dir), 0);
        assert!(needs_project_dir(&items, &Triggers::default()));
        assert!(!needs_project_dir(&items, &with(BindTrigger::Any)));
    }

    /// `elevated` wins over the item's own kind; `other` covers the rest;
    /// a baseline item never fires.
    #[test]
    fn elevated_and_other() {
        let elevated_bind = it(
            Item::Bind {
                source: "/var/run/docker.sock".into(),
                rw: true,
            },
            true,
            ItemStatus::New,
        );
        let cap = it(
            Item::Cap {
                name: "NET_ADMIN".into(),
            },
            false,
            ItemStatus::New,
        );
        let known = it(Item::Privileged, true, ItemStatus::InBaseline);
        let items = [elevated_bind.clone(), cap.clone(), known];
        let t = Triggers {
            new_bind: BindTrigger::Never,
            ..Triggers::default()
        };
        assert_eq!(evaluate(&items, &t, None), [elevated_bind.clone(), cap]);
        let t = Triggers {
            elevated: Ask::Never,
            new_bind: BindTrigger::Any,
            other: Ask::Never,
            ..Triggers::default()
        };
        assert_eq!(
            fired(&items, &t, None),
            0,
            "elevated: never wins over new_bind"
        );
    }
}
