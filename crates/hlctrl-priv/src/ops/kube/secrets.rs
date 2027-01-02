//! `kube.secret_*`: the files in an application's `secrets/`, where its
//! kustomization's `secretGenerator` reads values from.
//!
//! What they do to a file is what `secret.*` does to a compose project's
//! ([`crate::ops::secret`]), and as there no value is returned or logged. Two
//! things differ: an env file is written as kustomize reads it
//! ([`EnvForm::Literal`]), and the scope is the application's namespace.
//!
//! A tenant's application is one whose kustomization puts every object in a
//! namespace of the tenant's, and whose applies made nothing elsewhere. A
//! write reaches the cluster only with the next apply, which judges it.

use std::sync::Arc;

use super::{KubeEnv, TENANT_SCOPE, apply, in_scope, kustomization};
use crate::env::{EnvForm, EnvKey};
use crate::fsops::resolve::open_path;
use crate::fsops::stat::kind_of;
use crate::guard::Operation;
use crate::kube::{generated, render};
use crate::ops::caller::Caller;
use crate::ops::secret::{
    check_copy, check_slot, delete_at, list_dir, project_secret, put_value, random_value,
    read_slot, require_env_name,
};
use crate::ops::{Checked, check_fs, denied, helper_error, schema};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::fs_ops::SecretPutResult;
use crate::proto::kube_write::{
    KubeApp, KubeRole, KubeSecretCopy, KubeSecretCopyParams, KubeSecretDelete,
    KubeSecretDeleteParams, KubeSecretFrom, KubeSecretGenerate, KubeSecretGenerateParams,
    KubeSecretList, KubeSecretListResult, KubeSecretSet, KubeSecretSetParams,
};
use crate::proto::types::{FsAbsPath, FsPathRef, Kind, Mutated, RelPath, SecretName};
use crate::server::{CallContext, Dispatcher};

const FORM: EnvForm = EnvForm::Literal;

pub(super) fn register(d: &mut Dispatcher, env: &Arc<KubeEnv>) {
    let e = env.clone();
    d.register::<KubeSecretList, _>(move |_ctx, p| list(&e, &p.role, &p.app));
    let e = env.clone();
    d.register::<KubeSecretSet, _>(move |ctx, p| set(&e, ctx, &p));
    let e = env.clone();
    d.register::<KubeSecretGenerate, _>(move |ctx, p| generate(&e, ctx, &p));
    let e = env.clone();
    d.register::<KubeSecretCopy, _>(move |ctx, p| copy(&e, ctx, &p));
    let e = env.clone();
    d.register::<KubeSecretDelete, _>(move |ctx, p| delete(&e, ctx, &p));
}

/// An application whose secrets the caller may reach.
struct App {
    dir: String,
    namespace: Option<String>,
}

/// # Errors
///
/// `not_found` for no such directory; `denied` (`tenant_scope`) for one that
/// is not known to be the tenant's, there or not.
fn open_app(env: &KubeEnv, role: &KubeRole, app: &KubeApp) -> Result<App, HelperError> {
    let dir = format!("{}/{}", env.manifests()?, app.as_str());
    let found = || {
        let host = env.rt.roots.host().map_err(|e| helper_error(e, &dir))?;
        let rel = RelPath::parse(dir.trim_start_matches('/'))
            .map_err(|e| HelperError::internal(e.to_string()))?;
        let (_, st) = open_path(host, &rel).map_err(|e| helper_error(e, &dir))?;
        if kind_of(st.st_mode) != Kind::Dir {
            return Err(
                HelperError::new(ErrorKind::NotFound, format!("{dir} is no directory"))
                    .with("target", dir.as_str()),
            );
        }
        // kustomize refuses a directory with two.
        let mut texts = generated::FILES
            .iter()
            .filter_map(|f| kustomization(host, &rel.join(f).ok()?));
        Ok(match (texts.next(), texts.next()) {
            (Some(text), None) => render::namespace(&text),
            _ => None,
        })
    };
    if *role == KubeRole::Admin {
        let namespace = found()?;
        return Ok(App { dir, namespace });
    }
    let recorded = env.records.read(app)?;
    match found() {
        Ok(Some(ns))
            if in_scope(role, &ns) && recorded.iter().all(|o| in_scope(role, &o.namespace)) =>
        {
            Ok(App {
                dir,
                namespace: Some(ns),
            })
        }
        _ => Err(apply::unknown_app(app)),
    }
}

/// `path` under the policy and the floor. The caller's scope was settled by
/// [`open_app`], which a policy knows nothing of.
pub(super) fn checked<'a>(
    env: &'a KubeEnv,
    path: &str,
    op: Operation,
) -> Result<Checked<'a>, HelperError> {
    let path = FsAbsPath::parse(path).map_err(|e| HelperError::internal(e.to_string()))?;
    check_fs(&env.rt, &FsPathRef::Abs(path), op, &Caller::Admin)
}

fn secret<'a>(
    env: &'a KubeEnv,
    role: &KubeRole,
    app: &KubeApp,
    name: &SecretName,
    op: Operation,
) -> Result<Checked<'a>, HelperError> {
    let app = open_app(env, role, app)?;
    checked(env, &format!("{}/secrets/{name}", app.dir), op)
}

fn list(
    env: &KubeEnv,
    role: &KubeRole,
    app: &KubeApp,
) -> Result<KubeSecretListResult, HelperError> {
    let app = open_app(env, role, app)?;
    let at = checked(env, &format!("{}/secrets", app.dir), Operation::Read)?;
    Ok(KubeSecretListResult {
        entries: list_dir(&env.rt, &at)?.entries,
        dir: app.dir,
        namespace: app.namespace,
    })
}

/// Write `value` under the lock of the applies, so that none renders half of
/// it.
fn put(
    env: &KubeEnv,
    ctx: &CallContext<'_>,
    at: &Checked<'_>,
    key: Option<&EnvKey>,
    value: &[u8],
    replace: bool,
) -> Result<SecretPutResult, HelperError> {
    let mut keys = apply::keys()?;
    keys.extend(&at.mutation_keys());
    let _scope = env.rt.locker.scope(ctx, &keys)?;
    put_value(&env.rt, at, key, FORM, value, replace)
}

fn set(
    env: &KubeEnv,
    ctx: &mut CallContext<'_>,
    p: &KubeSecretSetParams,
) -> Result<SecretPutResult, HelperError> {
    check_slot(&p.to.name, p.to.key.as_ref(), "key")?;
    let at = secret(env, &p.role, &p.to.app, &p.to.name, Operation::Mutate)?;
    let value = ctx.read_input(&p.value)?;
    put(env, ctx, &at, p.to.key.as_ref(), &value, true)
}

fn generate(
    env: &KubeEnv,
    ctx: &CallContext<'_>,
    p: &KubeSecretGenerateParams,
) -> Result<SecretPutResult, HelperError> {
    check_slot(&p.to.name, p.to.key.as_ref(), "key")?;
    let at = secret(env, &p.role, &p.to.app, &p.to.name, Operation::Mutate)?;
    let value = random_value(p.bytes, p.alphabet)?;
    put(
        env,
        ctx,
        &at,
        p.to.key.as_ref(),
        value.as_bytes(),
        p.replace,
    )
}

fn copy(
    env: &KubeEnv,
    ctx: &CallContext<'_>,
    p: &KubeSecretCopyParams,
) -> Result<SecretPutResult, HelperError> {
    let (name, key) = match &p.from {
        KubeSecretFrom::App(s) => (&s.name, s.key.as_ref()),
        KubeSecretFrom::Project(s) => (&s.name, s.key.as_ref()),
    };
    check_copy(name, key, &p.to.name, p.to.key.as_ref())?;
    let (from, form) = match &p.from {
        KubeSecretFrom::App(s) if *s == p.to => {
            return Err(schema("to", "from and to name the same secret"));
        }
        KubeSecretFrom::App(s) => (
            secret(env, &p.role, &s.app, &s.name, Operation::Read)?,
            FORM,
        ),
        KubeSecretFrom::Project(s) => {
            if p.role != KubeRole::Admin {
                return Err(denied(
                    TENANT_SCOPE,
                    s.project.as_str(),
                    "only the owner copies a compose project's secret to an application",
                ));
            }
            let at = project_secret(&env.rt, &s.project, &s.name, Operation::Read)?;
            (at, EnvForm::Dotenv)
        }
    };
    let to = secret(env, &p.role, &p.to.app, &p.to.name, Operation::Mutate)?;
    // Both ends as one set: the source does not change under the copy.
    let mut keys = apply::keys()?;
    keys.extend(&from.mutation_keys());
    keys.extend(&to.mutation_keys());
    let _scope = env.rt.locker.scope(ctx, &keys)?;
    let value = read_slot(&from, key, form)?;
    put_value(&env.rt, &to, p.to.key.as_ref(), FORM, &value, p.replace)
}

fn delete(
    env: &KubeEnv,
    ctx: &CallContext<'_>,
    p: &KubeSecretDeleteParams,
) -> Result<Mutated, HelperError> {
    if p.key.is_some() {
        require_env_name(&p.name)?;
    }
    let at = secret(env, &p.role, &p.app, &p.name, Operation::Mutate)?;
    let mut keys = apply::keys()?;
    keys.extend(&at.mutation_keys());
    delete_at(&env.rt, ctx, &at, p.key.as_ref(), FORM, &keys)
}
