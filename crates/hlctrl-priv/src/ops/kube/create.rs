//! `kube.create`: the directory of a new application, with its manifests and
//! the kustomization that puts them in one namespace.
//!
//! It writes into a directory that was not there, so it changes nothing of
//! anybody's. The namespace is a parameter, not text to be read back, and the
//! kustomization is written here: it is what says whose the application is.

use std::sync::Arc;

use super::{KubeEnv, TENANT_SCOPE, apply, in_scope, secrets::checked};
use crate::fsops::attrs::{default_mode_for, new_object_attrs};
use crate::fsops::create::create_dir;
use crate::fsops::resolve::locate;
use crate::guard::Operation;
use crate::kube::render;
use crate::ops::file::{Disclose, write_cas};
use crate::ops::{conflict, denied, helper_error, schema};
use crate::proto::error::HelperError;
use crate::proto::kube_write::{
    KUBE_MANIFESTS_MAX, KubeCreate, KubeCreateParams, KubeCreated, KubeRole,
};
use crate::proto::types::Expect;
use crate::server::{CallContext, Dispatcher};

pub(super) fn register(d: &mut Dispatcher, env: &Arc<KubeEnv>) {
    let e = env.clone();
    d.register::<KubeCreate, _>(move |ctx, p| create(&e, ctx, &p));
}

fn create(
    env: &KubeEnv,
    ctx: &CallContext<'_>,
    p: &KubeCreateParams,
) -> Result<KubeCreated, HelperError> {
    let ns = p.namespace.as_str();
    if !in_scope(&p.role, ns) {
        return Err(denied(
            TENANT_SCOPE,
            ns,
            format!("namespace {ns} is not one of this caller's"),
        ));
    }
    if p.manifests.len() > KUBE_MANIFESTS_MAX {
        return Err(HelperError::limit_exceeded(
            "bytes of manifests",
            KUBE_MANIFESTS_MAX as u64,
            p.manifests.len() as u64,
        ));
    }
    if render::objects(&p.manifests).map_or(true, |o| o.is_empty()) {
        return Err(schema("manifests", "they hold no object"));
    }
    let recorded = env.records.read(&p.app)?;
    if matches!(p.role, KubeRole::Tenant(_))
        && !recorded.iter().all(|o| in_scope(&p.role, &o.namespace))
    {
        return Err(apply::unknown_app(&p.app));
    }

    let dir = format!("{}/{}", env.manifests()?, p.app.as_str());
    let kustomization = format!("namespace: {ns}\nresources:\n  - app.yaml\n");
    let files = [
        ("app.yaml", p.manifests.as_str()),
        // Last: without it the directory is no application yet.
        ("kustomization.yaml", kustomization.as_str()),
    ];
    let at = checked(env, &dir, Operation::Mutate)?;
    let mut keys = apply::keys()?;
    keys.extend(&at.mutation_keys());
    let _scope = env.rt.locker.scope(ctx, &keys)?;

    let made = locate(at.root, &at.rel).map_err(|e| helper_error(e, &dir))?;
    if made.stat().map_err(|e| helper_error(e, &dir))?.is_some() {
        return Err(match p.role {
            KubeRole::Admin => {
                conflict("exists", format!("{dir} is there already")).with("target", dir)
            }
            KubeRole::Tenant(_) => apply::unknown_app(&p.app),
        });
    }
    let parent = made.parent_stat().map_err(|e| helper_error(e, &dir))?;
    let attrs = new_object_attrs(
        &parent,
        &Default::default(),
        true,
        default_mode_for(parent.st_mode, true),
        &env.rt.accounts,
    )
    .map_err(|e| helper_error(e, &dir))?;
    create_dir(&made, attrs).map_err(|e| helper_error(e, &dir))?;
    for (name, text) in files {
        let path = format!("{dir}/{name}");
        let at = checked(env, &path, Operation::Mutate)?;
        let located = locate(at.root, &at.rel).map_err(|e| helper_error(e, &path))?;
        write_cas(
            &env.rt,
            &located,
            &path,
            &Expect::Absent,
            &Default::default(),
            None,
            text.as_bytes(),
            Disclose::Never,
        )?;
    }
    Ok(KubeCreated { dir, kustomization })
}
