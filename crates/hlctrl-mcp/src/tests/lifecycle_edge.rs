//! The project lifecycle tools at the MCP edge, over a lab node
//! (`hlctrl_core::lifecycle::lab`): each tool's happy path with its
//! changelog entry, the one approval and what a decline leaves, what a
//! grant is refused, and a run that stops part-way.

use approval::elicit::Answer;
use hlctrl_core::lifecycle::lab::{Filesystem, Lab};
use hlctrl_priv::proto::docker_ops::ComposeVerb;

use super::*;

/// A server over `lab`, its state clone under `tmp`, with the lab's
/// standards section as its policy.
fn lab_server(lab: &Lab, tmp: &std::path::Path) -> HomelabServer {
    let state = lab.state_repo(tmp);
    let mut server = test_server(&state, Arc::new(lab.h.clone()));
    server.policy =
        policy::SharedPolicy::new(policy::PolicyConfig::from_yaml(Lab::STANDARDS_YAML).unwrap());
    server
}

fn args<T: serde::de::DeserializeOwned>(v: Value) -> Parameters<T> {
    Parameters(serde_json::from_value(v).expect("tool arguments"))
}

fn statuses(out: &Value) -> Vec<(String, String)> {
    out["steps"]
        .as_array()
        .or_else(|| out["data"]["steps"].as_array())
        .into_iter()
        .flatten()
        .map(|s| {
            (
                s["id"].as_str().unwrap_or_default().to_string(),
                s["status"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

fn steps(v: &[(&str, &str)]) -> Vec<(String, String)> {
    v.iter()
        .map(|(a, b)| ((*a).to_string(), (*b).to_string()))
        .collect()
}

fn datasets(lab: &Lab) -> Vec<String> {
    lab.st().datasets.keys().cloned().collect()
}

fn teardown_args() -> Value {
    json!({"node": "box4", "project": "media", "reason": "retired"})
}

/// The summary's step section: a `Steps:` heading, then each step.
fn assert_steps_listed(summary: &str, actions: &[&str]) {
    let at = summary
        .find("Steps:")
        .unwrap_or_else(|| panic!("no Steps: section in {summary}"));
    let tail = &summary[at..];
    for a in actions {
        assert!(tail.contains(a), "{a:?} not listed in {summary}");
    }
}

/// An uninspected process refuses the teardown before the prompt;
/// `accept_uninspected` runs it, and the prompt names the process.
#[tokio::test]
async fn teardown_accepts_an_uninspected_process_only_when_told() {
    let Some(lab) = Lab::new() else { return };
    lab.uninspected(4242, "fuse-overlayfs");
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let (Json(out), asked) = in_asking_session(
        "homelab_project_teardown",
        &[],
        server.homelab_project_teardown(args(teardown_args())),
    )
    .await;
    assert_eq!(out.0["rule"], "lifecycle:destroy_blocked", "{}", out.0);
    assert_eq!(out.0["data"]["blockers"][0]["pid"], 4242, "{}", out.0);
    assert!(asked.is_empty(), "{asked:?}");
    let mut a = teardown_args();
    a["accept_uninspected"] = json!(true);
    let (Json(out), asked) = in_asking_session(
        "homelab_project_teardown",
        &[Answer::Approved],
        server.homelab_project_teardown(args(a)),
    )
    .await;
    assert_eq!(out.0["outcome"], "complete", "{}", out.0);
    assert_eq!(asked.len(), 1);
    assert_steps_listed(&asked[0], &["process 4242 (fuse-overlayfs)"]);
    // A process names itself, and the journal's actions quote it.
    assert!(
        out.0["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["action"].as_str().unwrap().contains("fuse-overlayfs")),
        "{}",
        out.0
    );
    assert!(
        crate::untrusted::paths("homelab_project_teardown").contains(&"/steps/*/action"),
        "the actions are marked"
    );
}

#[tokio::test]
async fn teardown_asks_once_runs_every_step_and_logs_the_run() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let (Json(out), asked) = in_asking_session(
        "homelab_project_teardown",
        &[Answer::Approved],
        server.homelab_project_teardown(args(teardown_args())),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(
        statuses(&out),
        steps(&[
            ("compose_down", "done"),
            ("own_networks", "skipped"),
            ("edit", "done"),
            ("self_network", "done"),
            ("up", "done"),
            ("network_remove", "done"),
            ("destroy", "done"),
            ("sanoid", "done"),
            ("destroy_replica", "done"),
            ("baseline", "done"),
        ]),
        "{out}"
    );
    assert_eq!(out["outcome"], "complete");
    // The node's baseline record was forgotten under the directory's lock
    // unit, and git's copy (there is none here) is reported with it.
    assert_eq!(
        lab.st().baseline_forgotten,
        vec![("media".to_string(), Some("media".to_string()))]
    );
    assert_eq!(out["history"]["status"], "unchanged", "{out}");
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_steps_listed(
        &asked[0],
        &[
            "compose down --rmi all media on box4",
            "destroy dataset tank/apps/media",
            "remove sanoid sections at or under tank/apps/media",
        ],
    );
    // Through the helper: compose.run down --rmi all, then traefik's up.
    let runs: Vec<(String, ComposeVerb)> = lab
        .st()
        .compose
        .iter()
        .map(|(p, v, _)| (p.clone(), *v))
        .collect();
    assert_eq!(
        runs,
        vec![
            ("media".to_string(), ComposeVerb::Rmi),
            ("traefik".to_string(), ComposeVerb::Up)
        ]
    );
    assert!(!datasets(&lab).contains(&"tank/apps/media".to_string()));
    assert!(lab.st().sanoid.is_empty());
    // One changelog entry, landed.
    assert_eq!(out["changelog"]["logged"], true, "{out}");
    assert_eq!(Lab::landed(tmp.path()).len(), 1);
}

/// The baseline step is not a reason to fail a teardown whose project is
/// gone: when the helper cannot forget the record the run is complete, the
/// step is skipped with the cause, the record is `left_for_you`, and no
/// history is touched (git keeps the copy of a record the node still holds).
#[tokio::test]
async fn a_baseline_the_node_cannot_forget_is_left_and_the_history_is_kept() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    lab.st().fail_baseline_forget = true;
    let (Json(out), _) = in_asking_session(
        "homelab_project_teardown",
        &[Answer::Approved],
        server.homelab_project_teardown(args(teardown_args())),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert_eq!(out["outcome"], "complete", "{out}");
    let step = out["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "baseline")
        .unwrap();
    assert_eq!(step["status"], "skipped", "{out}");
    // The cause keeps its structure: the error envelope beside the prose.
    assert!(step["detail"]["why"].is_string(), "{out}");
    assert!(step["detail"]["error"]["error"].is_string(), "{out}");
    let left = out["left_for_you"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["kind"] == "baseline")
        .unwrap_or_else(|| panic!("{out}"));
    assert!(left["why"].is_string(), "{out}");
    assert_eq!(left["error"], step["detail"]["error"], "{out}");
    assert!(out.get("history").is_none(), "{out}");
}

#[tokio::test]
async fn a_declined_teardown_runs_nothing_and_logs_nothing() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let before = datasets(&lab);
    let (Json(out), asked) = in_asking_session(
        "homelab_project_teardown",
        &[Answer::Declined],
        server.homelab_project_teardown(args(teardown_args())),
    )
    .await;
    assert_eq!(out.0["error"], "approval_declined", "{}", out.0);
    assert_eq!(asked.len(), 1);
    assert_eq!(datasets(&lab), before);
    assert!(lab.st().compose.is_empty());
    assert!(lab.h.calls_of(Method::ComposeRun).is_empty());
    assert!(Lab::landed(tmp.path()).is_empty());
}

#[tokio::test]
async fn a_held_snapshot_refuses_the_teardown_before_anything_is_asked() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    lab.hold("tank/apps/media@daily", "keep");
    let (Json(out), asked) = in_asking_session(
        "homelab_project_teardown",
        &[Answer::Approved],
        server.homelab_project_teardown(args(teardown_args())),
    )
    .await;
    assert_eq!(out.0["error"], "denied", "{}", out.0);
    assert_eq!(out.0["rule"], "lifecycle:destroy_blocked", "{}", out.0);
    assert_eq!(out.0["hints"][0]["usage_section"], "lifecycle", "{}", out.0);
    assert!(asked.is_empty(), "{asked:?}");
    assert!(lab.st().compose.is_empty());
}

#[tokio::test]
async fn a_failed_destroy_is_lifecycle_incomplete_with_the_journal_logged() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    lab.fail_destroys();
    let (Json(out), _) = in_asking_session(
        "homelab_project_teardown",
        &[Answer::Approved],
        server.homelab_project_teardown(args(teardown_args())),
    )
    .await;
    let out = out.0;
    assert_eq!(out["error"], "lifecycle_incomplete", "{out}");
    assert!(lab.st().baseline_forgotten.is_empty(), "the record stays");
    assert!(out.get("history").is_none(), "{out}");
    let st = statuses(&out);
    let at = st.iter().position(|(id, _)| id == "destroy").unwrap();
    assert_eq!(st[at].1, "failed", "{out}");
    assert!(
        st[..at].iter().all(|(_, s)| s == "done" || s == "skipped"),
        "{out}"
    );
    assert!(st[at + 1..].iter().all(|(_, s)| s == "not_run"), "{out}");
    assert!(
        out["cause"]["message"]
            .as_str()
            .unwrap()
            .contains("zfs destroy failed")
    );
    assert_eq!(lab.st().sanoid.len(), 1, "the section stays with the data");
    assert_eq!(Lab::landed(tmp.path()).len(), 1, "a partial run is logged");
}

#[tokio::test]
async fn a_grant_is_refused_teardown_rename_and_route_without_a_call() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let tenant = grant_with(json!({"allow": [{
        "ops": ["compose.restart"],
        "target": {"type": "project", "node": "box4", "project": "media"}}]}));
    let Json(out) = principal::scope(
        tenant.clone(),
        server.homelab_project_teardown(args(teardown_args())),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    let Json(out) = principal::scope(
        tenant.clone(),
        server.homelab_project_rename(args(
            json!({"node": "box4", "project": "media", "to": "films", "reason": "r"}),
        )),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    let Json(out) = principal::scope(
        tenant,
        server.homelab_project_route(args(
            json!({"node": "box4", "slug": "books", "action": "add", "reason": "r"}),
        )),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    assert!(lab.h.calls().is_empty(), "{:?}", lab.h.methods());
}

#[tokio::test]
async fn rename_asks_once_and_lists_what_still_names_the_old_path() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let old = lab.apps().join("media").display().to_string();
    lab.unit_naming("media-sync.service", &old);
    let (Json(out), asked) = in_asking_session(
        "homelab_project_rename",
        &[Answer::Approved],
        server.homelab_project_rename(args(
            json!({"node": "box4", "project": "media", "to": "films", "reason": "r"}),
        )),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert!(statuses(&out).iter().all(|(_, s)| s == "done"), "{out}");
    assert_eq!(asked.len(), 1);
    assert_steps_listed(&asked[0], &["zfs rename tank/apps/media tank/apps/films"]);
    let left = out["left_for_you"].to_string();
    assert!(left.contains("media-sync.service"), "{out}");
    assert!(datasets(&lab).contains(&"tank/apps/films".to_string()));
    assert_eq!(out["changelog"]["logged"], true, "{out}");
}

#[tokio::test]
async fn a_declined_rename_renames_nothing() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let (Json(out), _) = in_asking_session(
        "homelab_project_rename",
        &[Answer::Declined],
        server.homelab_project_rename(args(
            json!({"node": "box4", "project": "media", "to": "films", "reason": "r"}),
        )),
    )
    .await;
    assert_eq!(out.0["error"], "approval_declined", "{}", out.0);
    assert!(datasets(&lab).contains(&"tank/apps/media".to_string()));
    assert!(lab.h.calls_of(Method::ZfsRename).is_empty());
    assert!(lab.h.calls_of(Method::ComposeRun).is_empty());
}

#[tokio::test]
async fn route_add_asks_with_the_rp_change_and_runs_its_steps() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let (Json(out), asked) = in_asking_session(
        "homelab_project_route",
        &[Answer::Approved],
        server.homelab_project_route(args(
            json!({"node": "box4", "slug": "books", "action": "add", "reason": "r"}),
        )),
    )
    .await;
    let out = out.0;
    assert_eq!(
        statuses(&out),
        steps(&[
            ("edit", "done"),
            ("self_network", "done"),
            ("up", "done"),
            ("confirm", "done"),
        ]),
        "{out}"
    );
    assert_eq!(asked.len(), 1);
    assert!(asked[0].contains("net-rp-books"), "{}", asked[0]);
    assert_steps_listed(&asked[0], &["compose up traefik proxy on box4"]);
    assert_eq!(out["changelog"]["logged"], true, "{out}");
}

/// A route remove goes ahead whatever stopped container needs the network:
/// the approval and the step's detail name it, both marked as others' text.
/// It is asked about though traefik's file, which never declared the network,
/// is not edited.
#[tokio::test]
async fn route_remove_names_the_stopped_container_that_needs_the_network() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    lab.st().networks.push(hlctrl_core::lifecycle::lab::network(
        "net-rp-books",
        "traefik",
        true,
        &[],
    ));
    lab.stopped_user("other-idle", "other", "net-rp-books");
    let (Json(out), asked) = in_asking_session(
        "homelab_project_route",
        &[Answer::Approved],
        server.homelab_project_route(args(
            json!({"node": "box4", "slug": "books", "action": "remove", "reason": "r"}),
        )),
    )
    .await;
    let out = out.0;
    assert_eq!(out["outcome"], "complete", "{out}");
    let step = out["steps"].as_array().unwrap().last().unwrap();
    for said in [&step["action"], &step["detail"]["note"]] {
        assert!(said.as_str().unwrap().contains("other-idle"), "{out}");
    }
    assert_eq!(asked.len(), 1);
    assert!(asked[0].contains("other-idle"), "{}", asked[0]);
    let paths = crate::untrusted::paths("homelab_project_route");
    for p in ["/steps/*/action", "/steps/*/detail"] {
        assert!(paths.contains(&p), "{p}");
    }
}

#[tokio::test]
async fn create_runs_unasked_with_configured_props_and_asks_for_a_route() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let svc = json!([{"name": "web", "image": "nginx:latest",
                      "healthcheck": "wget -qO- http://127.0.0.1/ || exit 1"}]);
    // No route, the configured properties, an allowed dataset: unasked.
    let (Json(out), asked) = in_asking_session(
        "homelab_project_create",
        &[],
        server.homelab_project_create(args(json!({
            "node": "box4", "project": "photos", "reason": "r",
            "scaffold": {"services": svc}}))),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    assert!(asked.is_empty(), "{asked:?}");
    assert_eq!(
        statuses(&out),
        steps(&[
            ("dataset", "done"),
            ("sanoid", "done"),
            ("env", "done"),
            ("secrets_dir", "done"),
            ("scaffold", "done"),
        ]),
        "{out}"
    );
    assert!(lab.apps().join("photos/compose.yaml").is_file());
    // With a route: asked, and a decline creates nothing.
    let (Json(out), asked) = in_asking_session(
        "homelab_project_create",
        &[Answer::Declined],
        server.homelab_project_create(args(json!({
            "node": "box4", "project": "books", "reason": "r", "route": {}}))),
    )
    .await;
    assert_eq!(out.0["error"], "approval_declined", "{}", out.0);
    assert_eq!(asked.len(), 1);
    assert_steps_listed(&asked[0], &["create dataset tank/apps/books"]);
    assert!(!lab.apps().join("books").exists());
}

#[tokio::test]
async fn a_scaffold_service_without_a_healthcheck_is_refused_with_a_hint() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let Json(out) = server
        .homelab_project_create(args(json!({
            "node": "box4", "project": "photos", "reason": "r",
            "scaffold": {"services": [{"name": "web", "image": "nginx:latest"}]}})))
        .await;
    assert_eq!(out.0["rule"], "lifecycle:healthcheck_required", "{}", out.0);
    assert_eq!(out.0["hints"][0]["usage_section"], "standards", "{}", out.0);
    assert!(!lab.apps().join("photos").exists());
}

#[tokio::test]
async fn a_grant_creates_in_its_root_without_a_route_and_only_there() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let rooted = grant_with(json!({"allow": [{
        "ops": ["project.create"],
        "target": {"type": "root", "node": "box4", "root": "apps"}}]}));
    // A route is the owner's.
    let Json(out) = principal::scope(
        rooted.clone(),
        server.homelab_project_create(args(json!({
            "node": "box4", "project": "photos", "reason": "r", "route": {}}))),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    assert!(!lab.apps().join("photos").exists());
    // A grant with no create rule.
    let other = grant_with(json!({"allow": [{
        "ops": ["compose.restart"],
        "target": {"type": "project", "node": "box4", "project": "media"}}]}));
    let Json(out) = principal::scope(
        other,
        server.homelab_project_create(args(json!({
            "node": "box4", "project": "photos", "reason": "r"}))),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    assert!(lab.h.calls_of(Method::ZfsCreate).is_empty());
    // Its root, no route: created, never asked.
    let (Json(out), asked) = in_asking_session(
        "homelab_project_create",
        &[],
        principal::scope(
            rooted,
            server.homelab_project_create(args(json!({
                "node": "box4", "project": "photos", "reason": "r"}))),
        ),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert!(asked.is_empty());
    assert!(datasets(&lab).contains(&"tank/apps/photos".to_string()));
}

const NON_ZFS: [Filesystem; 2] = [Filesystem::Btrfs, Filesystem::Directory];

/// On btrfs and directory nodes the same tools run: a create (unasked
/// without a route, for the owner and for a grant in its root), a teardown
/// asked once with the irreversibility in the prompt, a rename that
/// rewrites another project's `.env`, each logged.
#[tokio::test]
async fn create_teardown_and_rename_run_on_btrfs_and_directory_nodes() {
    for fs in NON_ZFS {
        let Some(lab) = Lab::with(fs) else { return };
        let tmp = tempfile::tempdir().unwrap();
        let server = lab_server(&lab, tmp.path());
        let step = if fs == Filesystem::Btrfs {
            "subvolume"
        } else {
            "directory"
        };
        let (Json(out), asked) = in_asking_session(
            "homelab_project_create",
            &[],
            server.homelab_project_create(args(json!({
                "node": "box4", "project": "photos", "reason": "r"}))),
        )
        .await;
        let out = out.0;
        assert!(out.get("error").is_none(), "{fs:?}: {out}");
        assert!(asked.is_empty());
        assert_eq!(
            statuses(&out),
            steps(&[(step, "done"), ("env", "done"), ("secrets_dir", "done")]),
            "{out}"
        );
        // A grant in its root creates there too.
        let rooted = grant_with(json!({"allow": [{
            "ops": ["project.create"],
            "target": {"type": "root", "node": "box4", "root": "apps"}}]}));
        let (Json(out), _) = in_asking_session(
            "homelab_project_create",
            &[],
            principal::scope(
                rooted,
                server.homelab_project_create(args(json!({
                    "node": "box4", "project": "books", "reason": "r"}))),
            ),
        )
        .await;
        assert!(out.0.get("error").is_none(), "{fs:?}: {}", out.0);
        assert!(lab.apps().join("books/.env").is_file());

        let old = lab.apps().join("media").display().to_string();
        std::fs::write(
            lab.apps().join("photos/compose.yaml"),
            "name: photos\nservices: {}\n",
        )
        .unwrap();
        std::fs::write(lab.apps().join("photos/.env"), format!("MEDIA={old}/x\n")).unwrap();
        let (Json(out), asked) = in_asking_session(
            "homelab_project_rename",
            &[Answer::Approved],
            server.homelab_project_rename(args(
                json!({"node": "box4", "project": "media", "to": "films", "reason": "r"}),
            )),
        )
        .await;
        let out = out.0;
        assert!(out.get("error").is_none(), "{fs:?}: {out}");
        assert!(statuses(&out).iter().all(|(_, s)| s == "done"), "{out}");
        assert_eq!(asked.len(), 1);
        assert_steps_listed(&asked[0], &["(dir.rename)", "replace "]);
        let new = lab.apps().join("films").display().to_string();
        assert_eq!(
            std::fs::read_to_string(lab.apps().join("photos/.env")).unwrap(),
            format!("MEDIA={new}/x\n")
        );

        let (Json(out), asked) = in_asking_session(
            "homelab_project_teardown",
            &[Answer::Approved],
            server.homelab_project_teardown(args(teardown_args())),
        )
        .await;
        let out = out.0;
        assert!(out.get("error").is_none(), "{fs:?}: {out}");
        assert_eq!(statuses(&out).last().unwrap().0, "baseline", "{out}");
        assert_eq!(out["history"]["status"], "unchanged", "{out}");
        assert_eq!(asked.len(), 1);
        assert_steps_listed(&asked[0], &["nothing can be restored"]);
        assert!(!lab.apps().join("films").exists());
        assert_eq!(
            Lab::landed(tmp.path()).len(),
            4,
            "{fs:?}: one entry per call"
        );
    }
}

/// What binds every caller on a directory node (a symlink the file tools do
/// not remove) refuses before the owner is asked; a down that fails on
/// btrfs is `lifecycle_incomplete` with the journal.
#[tokio::test]
async fn teardown_refusal_and_partial_run_on_btrfs_and_directory() {
    let Some(lab) = Lab::with(Filesystem::Directory) else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    std::os::unix::fs::symlink("/etc", lab.apps().join("media/etc")).unwrap();
    let (Json(out), asked) = in_asking_session(
        "homelab_project_teardown",
        &[],
        server.homelab_project_teardown(args(teardown_args())),
    )
    .await;
    assert_eq!(out.0["rule"], "lifecycle:destroy_blocked", "{}", out.0);
    assert!(asked.is_empty());
    assert!(lab.st().compose.is_empty());

    let Some(lab) = Lab::with(Filesystem::Btrfs) else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    lab.st().fail_compose.push(ComposeVerb::Rmi);
    let (Json(out), _) = in_asking_session(
        "homelab_project_teardown",
        &[Answer::Approved],
        server.homelab_project_teardown(args(teardown_args())),
    )
    .await;
    assert_eq!(out.0["error"], "lifecycle_incomplete", "{}", out.0);
    assert_eq!(statuses(&out.0)[0].1, "failed", "{}", out.0);
    assert!(lab.apps().join("media").is_dir());
}

/// `fix_references` takes `["none"]` or preflight ids; anything else is
/// refused before anything runs.
#[tokio::test]
async fn rename_fix_references_is_parsed_at_the_edge() {
    let Some(lab) = Lab::with(Filesystem::Directory) else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let Json(out) = server
        .homelab_project_rename(args(json!({
            "node": "box4", "project": "media", "to": "films", "reason": "r",
            "fix_references": ["bogus"]})))
        .await;
    assert_eq!(out.0["error"], "invalid_input", "{}", out.0);
    let Json(out) = server
        .homelab_project_rename(args(json!({
            "node": "box4", "project": "media", "to": "films", "reason": "r",
            "fix_references": ["ref-99"]})))
        .await;
    assert_eq!(out.0["error"], "invalid_input", "{}", out.0);
    assert!(lab.st().compose.is_empty());
    assert!(lab.apps().join("media").is_dir());
}

#[tokio::test]
async fn a_grants_drift_reads_only_its_own_projects() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    lab.st().stale = ["media-web".to_string(), "traefik-proxy".to_string()].into();
    let tenant = grant_with(json!({"allow": [{
        "ops": ["drift.read"],
        "target": {"type": "project", "node": "box4", "project": "media"}}]}));
    let Json(out) =
        principal::scope(tenant, server.homelab_drift(args(json!({"node": "box4"})))).await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    let text = out.to_string();
    assert!(!text.contains("traefik-proxy"), "{text}");
    assert!(text.contains("media-web"), "{text}");
    let skipped = out["nodes"][0]["skipped"].to_string();
    assert!(skipped.contains("orphan_networks"), "{out}");
    // A grant for another node's project is refused.
    let elsewhere = grant_with(json!({"allow": [{
        "ops": ["drift.read"],
        "target": {"type": "project", "node": "nodeZ", "project": "media"}}]}));
    let Json(out) = principal::scope(
        elsewhere,
        server.homelab_drift(args(json!({"node": "box4"}))),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
}

#[tokio::test]
async fn drift_orphan_containers_names_a_removed_services_container_for_the_operator() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    lab.st().containers.push(hlctrl_core::lifecycle::lab::Ctr {
        name: "media-old-1".into(),
        project: "media".into(),
        service: "old".into(),
        running: false,
        labels: Default::default(),
    });
    let Json(out) = server
        .homelab_drift(args(
            json!({"node": "box4", "checks": ["orphan_containers"]}),
        ))
        .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    let orphans = &out["nodes"][0]["checks"]["orphan_containers"]["orphans"];
    assert_eq!(orphans.as_array().unwrap().len(), 1, "{out}");
    assert_eq!(orphans[0]["container"], "media-old-1", "{out}");
    assert_eq!(orphans[0]["service"], "old", "{out}");
    assert_eq!(orphans[0]["state"], "exited", "{out}");
    // A grant gets the check skipped, like every node-wide one.
    let tenant = grant_with(json!({"allow": [{
        "ops": ["drift.read"],
        "target": {"type": "project", "node": "box4", "project": "media"}}]}));
    let Json(out) = principal::scope(
        tenant,
        server.homelab_drift(args(
            json!({"node": "box4", "checks": ["orphan_containers"]}),
        )),
    )
    .await;
    assert!(
        out.0["nodes"][0]["skipped"]
            .to_string()
            .contains("tenant_scope"),
        "{}",
        out.0
    );
}

/// The wire roles of `lab`'s `m` calls for `project`, in call order.
fn roles_for(lab: &Lab, m: Method, project: &str) -> Vec<Value> {
    lab.h
        .calls_of(m)
        .into_iter()
        .filter(|c| c.params["project"] == project)
        .map(|c| c.params["role"].clone())
        .collect()
}

/// A grant's create renders the scaffold for the caller its witness
/// resolved: the root rule's compose allowance, and the owner's trusted
/// mode for the new project's name, reach the helper.
#[tokio::test]
async fn a_grants_create_renders_its_scaffold_with_the_grants_allowance() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let mut server = lab_server(&lab, tmp.path());
    server.policy = policy::SharedPolicy::new(
        policy::PolicyConfig::from_yaml(&format!(
            "{}trusted_projects:\n  - {{node: box4, project: photos, reason: dev}}\n",
            Lab::STANDARDS_YAML
        ))
        .unwrap(),
    );
    let rooted = grant_with(json!({"allow": [{
        "ops": ["project.create"],
        "target": {"type": "root", "node": "box4", "root": "apps"},
        "compose": {"networks": ["net-ext"]}}]}));
    let svc = json!([{"name": "web", "image": "nginx:latest",
                      "healthcheck": "wget -qO- http://127.0.0.1/ || exit 1"}]);
    let Json(out) = principal::scope(
        rooted,
        server.homelab_project_create(args(json!({
            "node": "box4", "project": "photos", "reason": "r",
            "scaffold": {"services": svc}}))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    let roles = roles_for(&lab, Method::ComposeConfig, "photos");
    assert!(!roles.is_empty(), "the scaffold is rendered");
    for r in &roles {
        let allowance = &r["tenant"]["allowance"];
        assert_eq!(
            allowance["entries"][0]["fields"]["networks"],
            json!(["net-ext"]),
            "{r}"
        );
        assert_eq!(allowance["trusted"], json!(true), "{r}");
    }
}

/// A grant's drift reads each project for the allowance its grant gives
/// that project alone: one project's compose allowance, and one project's
/// trusted mode, never judges another's.
#[tokio::test]
async fn a_grants_drift_reads_each_project_with_that_projects_allowance() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let mut server = lab_server(&lab, tmp.path());
    server.policy = policy::SharedPolicy::new(
        policy::PolicyConfig::from_yaml(&format!(
            "{}trusted_projects:\n  - {{node: box4, project: media, reason: dev}}\n",
            Lab::STANDARDS_YAML
        ))
        .unwrap(),
    );
    let tenant = grant_with(json!({"allow": [
        {"ops": ["drift.read"],
         "target": {"type": "project", "node": "box4", "project": "media"},
         "compose": {"networks": ["net-ext"]}},
        {"ops": ["drift.read"],
         "target": {"type": "project", "node": "box4", "project": "traefik"}}]}));
    let Json(out) = principal::scope(
        tenant,
        server.homelab_drift(args(
            json!({"node": "box4", "checks": ["container_config", "standards"]}),
        )),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    for m in [Method::ComposeDrift, Method::ComposeConfig] {
        let media = roles_for(&lab, m, "media");
        assert!(!media.is_empty(), "{m:?} of media");
        for r in &media {
            assert_eq!(
                r["tenant"]["allowance"]["entries"][0]["fields"]["networks"],
                json!(["net-ext"]),
                "{m:?}: {r}"
            );
            assert_eq!(
                r["tenant"]["allowance"]["trusted"],
                json!(true),
                "{m:?}: {r}"
            );
        }
        let traefik = roles_for(&lab, m, "traefik");
        assert!(!traefik.is_empty(), "{m:?} of traefik");
        for r in &traefik {
            assert!(
                r["tenant"]["allowance"]["entries"]
                    .as_array()
                    .is_none_or(|e| e.is_empty()),
                "{m:?}: {r}"
            );
            assert!(r["tenant"]["allowance"]["trusted"].is_null(), "{m:?}: {r}");
        }
    }
}

/// The listing form of `homelab_compose_standards` reads each project a
/// grant keeps for the allowance its grant gives that project, as the
/// single-project form does: the allowance reaches the helper.
#[tokio::test]
async fn a_grants_standards_listing_reads_each_project_with_that_projects_allowance() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let tenant = grant_with(json!({"allow": [
        {"ops": ["compose.standards"],
         "target": {"type": "project", "node": "box4", "project": "media"},
         "compose": {"networks": ["net-ext"]}},
        {"ops": ["compose.standards"],
         "target": {"type": "project", "node": "box4", "project": "traefik"}}]}));
    let Json(out) = principal::scope(
        tenant,
        server.homelab_compose_standards(args(json!({"node": "box4"}))),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    let media = roles_for(&lab, Method::ComposeConfig, "media");
    assert!(!media.is_empty(), "media is read");
    for r in &media {
        assert_eq!(
            r["tenant"]["allowance"]["entries"][0]["fields"]["networks"],
            json!(["net-ext"]),
            "{r}"
        );
    }
    let traefik = roles_for(&lab, Method::ComposeConfig, "traefik");
    assert!(!traefik.is_empty(), "traefik is read");
    for r in &traefik {
        assert!(
            r["tenant"]["allowance"]["entries"]
                .as_array()
                .is_none_or(|e| e.is_empty()),
            "{r}"
        );
    }
}

/// An OAuth operator as a restricted `principals` entry sees it.
fn restricted_operator() -> Principal {
    Principal::Operator {
        credential: principal::OperatorCredential::OAuth,
        sub: Some("me".into()),
        client_id: Some("dbm".into()),
    }
}

/// An OAuth client restricted by `principals` gets the drift of the
/// projects its rules cover, as a grant does, and the node-wide checks are
/// skipped; the client is not read as the unrestricted admin.
#[tokio::test]
async fn a_restricted_operators_drift_reads_only_its_rules_projects() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    lab.st().stale = ["media-web".to_string(), "traefik-proxy".to_string()].into();
    let spec: grants::GrantSpec = serde_json::from_value(json!({"allow": [{
        "ops": ["drift.read"],
        "target": {"type": "project", "node": "box4", "project": "media"}}]}))
    .unwrap();
    let Json(out) = principal::scope_client_limit(
        Some(principal::ClientLimit::Rules(Arc::new(spec))),
        principal::scope(
            restricted_operator(),
            server.homelab_drift(args(json!({"node": "box4"}))),
        ),
    )
    .await;
    let out = out.0;
    assert!(out.get("error").is_none(), "{out}");
    let text = out.to_string();
    assert!(!text.contains("traefik-proxy"), "{text}");
    assert!(text.contains("media-web"), "{text}");
    assert!(
        out["nodes"][0]["skipped"]
            .to_string()
            .contains("tenant_scope"),
        "{out}"
    );
    // A node its rules do not list is refused before anything is read.
    let elsewhere: grants::GrantSpec = serde_json::from_value(json!({"allow": [{
        "ops": ["drift.read"],
        "target": {"type": "project", "node": "nodeZ", "project": "media"}}]}))
    .unwrap();
    let Json(out) = principal::scope_client_limit(
        Some(principal::ClientLimit::Rules(Arc::new(elsewhere))),
        principal::scope(
            restricted_operator(),
            server.homelab_drift(args(json!({"node": "box4"}))),
        ),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
}

/// A client removed by a reload after it was admitted reads nothing.
#[tokio::test]
async fn an_unlisted_clients_drift_is_refused() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    let Json(out) = principal::scope_client_limit(
        Some(principal::ClientLimit::Nothing),
        principal::scope(
            restricted_operator(),
            server.homelab_drift(args(json!({"node": "box4"}))),
        ),
    )
    .await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
}

/// An operator with no limit still reads every project and gets the
/// node-wide checks.
#[tokio::test]
async fn an_unrestricted_operators_drift_is_unchanged() {
    let Some(lab) = Lab::new() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let server = lab_server(&lab, tmp.path());
    lab.st().stale = ["media-web".to_string(), "traefik-proxy".to_string()].into();
    let Json(out) = principal::scope(
        restricted_operator(),
        server.homelab_drift(args(json!({"node": "box4"}))),
    )
    .await;
    let text = out.0.to_string();
    assert!(out.0.get("error").is_none(), "{text}");
    assert!(text.contains("traefik-proxy"), "{text}");
    assert!(text.contains("media-web"), "{text}");
    assert!(
        out.0["nodes"][0]["skipped"].as_array().unwrap().is_empty(),
        "{text}"
    );
}
