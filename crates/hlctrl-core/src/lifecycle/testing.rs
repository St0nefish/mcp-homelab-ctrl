//! A lifecycle context over a [`FakeHelper`], for the lifecycle tests.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use hlctrl_priv::proto::ops::HolderTool;

use super::compose_step::RecordingCompose;
use super::ctx::LifecycleCtx;
use super::judge::AdminCli;
use crate::caller::CallerRole;
use crate::config::Config;
use crate::inventory::Inventory;
use crate::priv_client::testing::FakeHelper;
use crate::standards::StandardsConfig;

/// The inventory of the canned node `box4`.
pub fn inventory() -> Inventory {
    crate::files::testing::inventory("/srv", None)
}

/// A `standards` section naming traefik and box4's lifecycle keys.
pub fn standards() -> StandardsConfig {
    StandardsConfig::from_server_yaml(
        "standards:\n  enabled: true\n  traefik_project: traefik\n  nodes:\n    box4:\n      \
         traefik_service: proxy\n      datasets:\n        props: {compression: lz4, atime: \"off\"}\n        \
         sanoid_template: docker\n      replica: {node: box4, prefix: tank/backup/syncoid}\n",
    )
    .unwrap()
    .unwrap()
}

/// The owned parts a [`LifecycleCtx`] borrows.
pub struct Parts {
    pub h: FakeHelper,
    pub inv: Inventory,
    pub cfg: Config,
    pub standards: StandardsConfig,
    pub compose: RecordingCompose,
}

impl Parts {
    pub fn new(h: FakeHelper) -> Self {
        Self {
            h,
            inv: inventory(),
            cfg: crate::files::testing::cfg(),
            standards: standards(),
            compose: RecordingCompose::new(),
        }
    }

    /// The admin's context.
    pub fn ctx(&self) -> LifecycleCtx<'_> {
        self.ctx_as(CallerRole::Admin)
    }

    pub fn ctx_as(&self, caller: CallerRole) -> LifecycleCtx<'_> {
        LifecycleCtx {
            runner: Arc::new(self.h.clone()),
            inv: &self.inv,
            cfg: &self.cfg,
            caller,
            standards: Some(&self.standards),
            file_rules: None,
            tool: HolderTool::Cli,
            reason: None,
            compose: &self.compose,
            judge: &AdminCli,
        }
    }
}
