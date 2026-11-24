//! `homelab_file_write` of a file whose parent directories do not exist:
//! the write creates them (`hlctrl_core::files::apply::write_file_gated`),
//! for a grant within its path coverage and for an operator, and a missing
//! parent is never a grant refusal or a `deny` audit row.

use super::*;

fn write(path: &str) -> FileWriteParams {
    FileWriteParams {
        changelog: None,
        service: Some("myapp".into()),
        root: None,
        node: Some("box4".into()),
        path: path.into(),
        kind: EntryKind::File,
        content: Some("x: 1\n".into()),
        read_sha256: None,
        owner: None,
        group: None,
        mode: None,
        reason: Some("seed".into()),
    }
}

fn layout(app: &std::path::Path) {
    std::fs::create_dir_all(app.join("conf")).unwrap();
    std::fs::create_dir_all(app.join("secrets")).unwrap();
}

/// A grant allowed `file.write` on the project writes under missing
/// directories: they are created and reported, and its audit row is an
/// `allow` on the file's path, with no `deny` note.
#[tokio::test]
async fn a_grant_writes_under_a_missing_parent_and_is_audited_allow() {
    let Some(n) = FileNode::writable(layout, "") else {
        return;
    };
    let tenant = grant_with(json!({"allow": [{"ops": ["file.write"],
        "target": {"type": "project", "node": "box4", "project": "myapp"}}]}));
    let (Json(out), notes) = audit::collect(principal::scope(
        tenant.clone(),
        n.server
            .homelab_file_write(Parameters(write("data/runs/x.yml"))),
    ))
    .await;
    assert!(out.0.get("error").is_none(), "{:?}", out.0);
    assert_eq!(out.0["created"], true);
    assert_eq!(
        out.0["created_dirs"],
        json!([
            n.app("data").display().to_string(),
            n.app("data/runs").display().to_string()
        ])
    );
    assert_eq!(
        std::fs::read_to_string(n.app("data/runs/x.yml")).unwrap(),
        "x: 1\n"
    );
    assert!(
        notes
            .iter()
            .all(|n| !matches!(n.outcome, audit::Outcome::Denied { .. })),
        "{notes:?}"
    );
    let row = audit::AuditRecord::for_call(&tenant, "homelab_file_write", &notes);
    assert_eq!(row.decision, audit::AuditDecision::Allow, "{row:?}");
    let target = row.target.expect("a target");
    assert_eq!(target["type"], "path", "{target}");
}

/// A path grant bounds the directories a write may create: a missing
/// parent outside its path is the grant's refusal, and nothing is created.
#[tokio::test]
async fn a_missing_parent_outside_a_path_grant_is_refused_and_not_created() {
    let Some(n) = FileNode::writable(layout, "") else {
        return;
    };
    let conf = n.app("conf").display().to_string();
    let spec = json!({"allow": [{"ops": ["file.write"],
        "target": {"type": "path", "node": "box4", "path": conf}}]});

    let (Json(out), notes) = audit::collect(principal::scope(
        grant_with(spec.clone()),
        n.server
            .homelab_file_write(Parameters(write("other/x.yml"))),
    ))
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{:?}", out.0);
    assert!(!n.app("other").exists());
    // Refused by its scope on the resolved path, not by a not-found.
    let denied: Vec<_> = notes
        .iter()
        .filter_map(|n| match &n.outcome {
            audit::Outcome::Denied { reason } => Some((reason.clone(), n.target.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(denied.len(), 1, "{notes:?}");
    assert!(!denied[0].0.contains("not_found"), "{denied:?}");
    assert_eq!(denied[0].1["type"], "path", "{denied:?}");

    // Inside its path, the same write creates its directories.
    let Json(out) = principal::scope(
        grant_with(spec),
        n.server
            .homelab_file_write(Parameters(write("conf/sub/x.yml"))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{:?}", out.0);
    assert!(n.app("conf/sub/x.yml").exists());
}

/// The secret area stays refused, missing parent or not, for both callers;
/// nothing is created there.
#[tokio::test]
async fn a_write_under_secrets_with_a_missing_parent_is_still_refused() {
    let Some(n) = FileNode::writable(layout, "") else {
        return;
    };
    let tenant = grant_with(json!({"allow": [{"ops": ["file.write"],
        "target": {"type": "project", "node": "box4", "project": "myapp"}}]}));
    let Json(out) = principal::scope(
        tenant,
        n.server
            .homelab_file_write(Parameters(write("secrets/sub/tok"))),
    )
    .await;
    assert!(out.0.get("error").is_some(), "{:?}", out.0);
    let Json(out) = n
        .server
        .homelab_file_write(Parameters(write("secrets/sub/tok")))
        .await;
    assert!(out.0.get("error").is_some(), "{:?}", out.0);
    assert!(!n.app("secrets/sub").exists());
}

/// The operator's write creates missing directories the same way.
#[tokio::test]
async fn an_operator_writes_under_a_missing_parent() {
    let Some(n) = FileNode::writable(layout, "") else {
        return;
    };
    let Json(out) = n
        .server
        .homelab_file_write(Parameters(write("a/b/c.txt")))
        .await;
    assert!(out.0.get("error").is_none(), "{:?}", out.0);
    assert_eq!(
        out.0["created_dirs"],
        json!([
            n.app("a").display().to_string(),
            n.app("a/b").display().to_string()
        ])
    );
    assert!(n.app("a/b/c.txt").exists());

    // A directory is still one level per call.
    let Json(out) = n
        .server
        .homelab_file_write(Parameters(FileWriteParams {
            kind: EntryKind::Dir,
            content: None,
            ..write("x/y")
        }))
        .await;
    assert_eq!(out.0["error"], "not_found", "{:?}", out.0);
    assert!(!n.app("x").exists());
}

/// A grant whose coverage is only the file itself cannot create the file's
/// missing parents: the outermost directory the write would create is
/// authorized too, and refused, before anything is created.
#[tokio::test]
async fn a_grant_covering_only_the_file_cannot_create_its_parents() {
    let Some(n) = FileNode::writable(layout, "") else {
        return;
    };
    let file = n.app("data/x.yml").display().to_string();
    let spec = json!({"allow": [{"ops": ["file.write"],
        "target": {"type": "path", "node": "box4", "path": file}}]});
    let (Json(out), notes) = audit::collect(principal::scope(
        grant_with(spec),
        n.server.homelab_file_write(Parameters(write("data/x.yml"))),
    ))
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{:?}", out.0);
    assert!(!n.app("data").exists());
    let denied: Vec<_> = notes
        .iter()
        .filter(|n| matches!(n.outcome, audit::Outcome::Denied { .. }))
        .collect();
    assert_eq!(denied.len(), 1, "{notes:?}");
    assert_eq!(denied[0].target["type"], "path", "{denied:?}");
    assert_eq!(
        denied[0].target["path"],
        n.app("data").display().to_string(),
        "{denied:?}"
    );
}

/// A grant on a directory above the missing ones creates them: every
/// directory the write makes lies within its coverage.
#[tokio::test]
async fn a_grant_covering_the_missing_directories_creates_them() {
    let Some(n) = FileNode::writable(layout, "") else {
        return;
    };
    let conf = n.app("conf").display().to_string();
    let spec = json!({"allow": [{"ops": ["file.write"],
        "target": {"type": "path", "node": "box4", "path": conf}}]});
    let Json(out) = principal::scope(
        grant_with(spec),
        n.server
            .homelab_file_write(Parameters(write("conf/a/b/x.yml"))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{:?}", out.0);
    assert_eq!(
        out.0["created_dirs"],
        json!([
            n.app("conf/a").display().to_string(),
            n.app("conf/a/b").display().to_string()
        ])
    );
    assert!(n.app("conf/a/b/x.yml").exists());
}

/// An OAuth operator restricted by `principals`.
fn restricted_operator() -> Principal {
    Principal::Operator {
        credential: principal::OperatorCredential::OAuth,
        sub: Some("me".into()),
        client_id: Some("dbm".into()),
    }
}

/// A client limit whose one rule allows `file.write` on `path`.
fn path_rules(path: &str) -> Option<principal::ClientLimit> {
    let spec: grants::GrantSpec = serde_json::from_value(json!({"allow": [{
        "ops": ["file.write"],
        "target": {"type": "path", "node": "box4", "path": path}}]}))
    .unwrap();
    Some(principal::ClientLimit::Rules(Arc::new(spec)))
}

/// An OAuth client restricted by `principals` is held to its rules'
/// coverage as a grant is: a rule on the file alone cannot create the
/// file's missing parents.
#[tokio::test]
async fn a_restricted_operator_covering_only_the_file_cannot_create_its_parents() {
    let Some(n) = FileNode::writable(layout, "") else {
        return;
    };
    let file = n.app("data/x.yml").display().to_string();
    let (Json(out), notes) = audit::collect(principal::scope_client_limit(
        path_rules(&file),
        principal::scope(
            restricted_operator(),
            n.server.homelab_file_write(Parameters(write("data/x.yml"))),
        ),
    ))
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{:?}", out.0);
    assert!(!n.app("data").exists());
    let denied: Vec<_> = notes
        .iter()
        .filter(|n| matches!(n.outcome, audit::Outcome::Denied { .. }))
        .collect();
    assert_eq!(denied.len(), 1, "{notes:?}");
    assert_eq!(denied[0].target["type"], "path", "{denied:?}");
    assert_eq!(
        denied[0].target["path"],
        n.app("data").display().to_string(),
        "{denied:?}"
    );
}

/// The restricted client's rule on a directory above the missing ones
/// covers them, and the write creates them.
#[tokio::test]
async fn a_restricted_operator_covering_the_missing_directories_creates_them() {
    let Some(n) = FileNode::writable(layout, "") else {
        return;
    };
    let conf = n.app("conf").display().to_string();
    let Json(out) = principal::scope_client_limit(
        path_rules(&conf),
        principal::scope(
            restricted_operator(),
            n.server
                .homelab_file_write(Parameters(write("conf/a/b/x.yml"))),
        ),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{:?}", out.0);
    assert_eq!(
        out.0["created_dirs"],
        json!([
            n.app("conf/a").display().to_string(),
            n.app("conf/a/b").display().to_string()
        ])
    );
}
