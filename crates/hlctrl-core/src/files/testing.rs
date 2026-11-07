//! Fixtures shared by the file modules' tests: a node helper over a tempdir
//! ([`fixture`]) or answering canned ([`canned_helper`]), and the inventory,
//! discovery match and resolution that go with them.

#![allow(clippy::unwrap_used)]

use hlctrl_priv::policy::schema::FsSection;
use hlctrl_priv::proto::HelperError;
use hlctrl_priv::proto::docker_ops::{ComposeLocate, LocateResult, ProjectSource};
use hlctrl_priv::proto::fs_ops::{PathResolve, PathResolveResult};
use hlctrl_priv::proto::types::{Kind, PathRef, RelPath, RootName};

use crate::config::Config;
use crate::error::Result;
use crate::files::target::{FileSelector, ResolvedFile, resolve_matched, resolve_root_file};
use crate::fs::guard::Operation;
use crate::inventory::Inventory;
use crate::priv_client::testing::{FakeHelper, RuntimeFixture, policy};
use crate::types::ServiceMatch;

/// The projects root's directory inside a [`fixture`]'s tempdir.
pub const APPS: &str = "apps";

/// The policy root a [`canned_helper`] serves.
pub const CANNED_ROOT: &str = "/pool1/docker/data";

/// A helper runtime over `<tmp>/apps`, a `projects = true` root holding the
/// project `myapp` (`compose.yaml`, `conf/`), with every path under it
/// allowed. `layout` runs after that, with the tempdir's path.
pub fn fixture(layout: impl FnOnce(&std::path::Path)) -> Option<RuntimeFixture> {
    RuntimeFixture::new(
        |t| {
            let app = t.join(APPS).join("myapp");
            std::fs::create_dir_all(app.join("conf")).unwrap();
            std::fs::write(app.join("compose.yaml"), "services: {}\n").unwrap();
            layout(t);
        },
        "roots:\n  apps:\n    path: \"{root}/apps\"\n    projects: true\n\
         fs:\n  allow_paths:\n    - \"{root}/apps/**\"\n",
    )
}

/// The plain (`projects = false`) root's directory inside a
/// [`roots_fixture`]'s tempdir.
pub const WORK: &str = "work";

/// A [`fixture`] with a second root, `work` at `<tmp>/work`, that holds no
/// projects, with every path under it allowed too.
pub fn roots_fixture(layout: impl FnOnce(&std::path::Path)) -> Option<RuntimeFixture> {
    RuntimeFixture::new(
        |t| {
            let app = t.join(APPS).join("myapp");
            std::fs::create_dir_all(app.join("conf")).unwrap();
            std::fs::write(app.join("compose.yaml"), "services: {}\n").unwrap();
            std::fs::create_dir_all(t.join(WORK)).unwrap();
            layout(t);
        },
        "roots:\n  apps:\n    path: \"{root}/apps\"\n    projects: true\n  \
         work:\n    path: \"{root}/work\"\n    projects: false\n\
         fs:\n  allow_paths:\n    - \"{root}/apps/**\"\n    - \"{root}/work/**\"\n",
    )
}

/// Resolve `rel` under root `root` of `box4`, as `homelab_file_*` with
/// `root` does.
pub async fn resolve_root(
    h: &FakeHelper,
    root: &str,
    rel: &str,
    op: Operation,
) -> Result<ResolvedFile> {
    resolve_root_as(h, crate::caller::CallerRole::Admin, root, rel, op).await
}

/// [`resolve_root`] for `caller`.
pub async fn resolve_root_as(
    h: &FakeHelper,
    caller: crate::caller::CallerRole,
    root: &str,
    rel: &str,
    op: Operation,
) -> Result<ResolvedFile> {
    let inv = inventory("/unused", None);
    resolve_root_file(
        h,
        &inv,
        &cfg(),
        caller,
        "box4",
        &RootName::parse(root).expect("a root name"),
        &FileSelector::Relative(rel.into()),
        op,
    )
    .await
}

/// Resolve the absolute `path` on `box4` for `caller`, as `homelab_file_*`
/// with `node` alone does.
pub async fn resolve_abs_as(
    h: &FakeHelper,
    caller: crate::caller::CallerRole,
    path: &str,
    op: Operation,
) -> Result<ResolvedFile> {
    let inv = inventory("/unused", None);
    crate::files::target::resolve_absolute_file(
        h,
        &inv,
        &cfg(),
        caller,
        "box4",
        &FileSelector::Relative(path.into()),
        op,
    )
    .await
}

/// One enabled node, `box4`, with `docker_root` and an optional
/// `filesystem`.
pub fn inventory(docker_root: &str, filesystem: Option<&str>) -> Inventory {
    let fs = filesystem
        .map(|f| format!("        filesystem: {f}\n"))
        .unwrap_or_default();
    Inventory::from_str(&format!(
        "nodes:\n    box4:\n        ssh_host: box4\n        ssh_user: admin\n        \
         docker_root: {docker_root}\n        enabled: true\n{fs}"
    ))
    .unwrap()
}

/// The container `which` finds for service `myapp`.
pub fn matched() -> ServiceMatch {
    ServiceMatch {
        project: "myapp".into(),
        service: "myapp".into(),
        node: "box4".into(),
        container: "myapp".into(),
        state: "running".into(),
        status: "Up".into(),
        image: "myimage".into(),
        compose_path: String::new(),
        ports: vec![],
        root: None,
    }
}

pub fn cfg() -> Config {
    Config::with_state_root("/nonexistent")
}

/// Resolve `selector` of `myapp` against a [`fixture`].
pub async fn resolve(
    h: &FakeHelper,
    fx: &RuntimeFixture,
    selector: &FileSelector,
    op: Operation,
) -> Result<ResolvedFile> {
    let root = format!("{}/{APPS}", fx.path().display());
    let inv = inventory(&root, None);
    resolve_matched(
        h,
        &inv,
        &cfg(),
        crate::caller::CallerRole::Admin,
        matched(),
        selector,
        op,
        false,
    )
    .await
}

/// A helper with one `projects = true` root at [`CANNED_ROOT`], every path
/// under it allowed, `myapp` located at `<root>/myapp` with `compose.yaml`,
/// and every `path.resolve` answered "an existing file".
pub fn canned_helper() -> FakeHelper {
    let h = FakeHelper::new();
    h.with_policy(policy(
        &[("apps", CANNED_ROOT, true)],
        FsSection {
            allow_paths: vec![format!("{CANNED_ROOT}/**")],
            ..Default::default()
        },
    ));
    h.on::<ComposeLocate, _>(|_| {
        Ok(LocateResult {
            dir: PathRef {
                root: RootName::parse("apps").unwrap(),
                rel: RelPath::parse("myapp").unwrap(),
            },
            files: vec![RelPath::parse("compose.yaml").unwrap()],
            from: ProjectSource::Probe,
        })
    });
    h.on::<PathResolve, _>(|p| {
        Ok::<_, HelperError>(PathResolveResult {
            exists: true,
            kind: Some(Kind::File),
            abs_path: format!("{CANNED_ROOT}/{}", p.path.rel()),
        })
    });
    h
}

/// Resolve `selector` of `myapp` against a [`canned_helper`].
pub async fn resolve_canned(
    h: &FakeHelper,
    selector: &FileSelector,
    op: Operation,
) -> Result<ResolvedFile> {
    let inv = inventory(CANNED_ROOT, None);
    resolve_matched(
        h,
        &inv,
        &cfg(),
        crate::caller::CallerRole::Admin,
        matched(),
        selector,
        op,
        false,
    )
    .await
}
