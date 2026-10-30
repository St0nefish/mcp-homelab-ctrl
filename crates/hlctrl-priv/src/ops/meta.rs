//! `meta.policy_get` (§11.2).

use std::sync::Arc;

use super::Runtime;
use crate::proto::ops::{MetaPolicyGet, NoParams, PolicyGetResult};
use crate::server::Dispatcher;

pub fn register(d: &mut Dispatcher, rt: &Arc<Runtime>) {
    let rt = rt.clone();
    d.register::<MetaPolicyGet, _>(move |_ctx, NoParams {}| {
        let file = rt.policy.file();
        Ok(PolicyGetResult {
            digest: rt.digest.clone(),
            peer_uid: file.peer_uid,
            exec_into_privileged: file.exec_into_privileged,
            roots: file.roots.clone(),
            fs: file.fs.clone(),
            bind: file.bind.clone(),
            compose: file.compose.clone(),
        })
    });
}
