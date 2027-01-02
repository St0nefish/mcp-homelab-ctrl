//! The replay of approved proposals: the digest check of every proposable
//! tool, the executor's ordering and failure handling, decisions, audit and
//! sweeps.

use hlctrl_priv::proto::method::Method;

use super::*;
use crate::approval::{ReplaySink, ReplayVerdict};
use crate::proposals::executor::DecideError;
use crate::proposals::{ProposalState, StepState};

const OWNER: &str = "owner@example.org";

/// Every proposable tool, with arguments the fixture's grant may propose.
fn proposable_cases() -> Vec<(&'static str, Value)> {
    let reason = "the alert says so";
    vec![
        (
            "homelab_compose",
            json!({"service": PROJECT, "operation": "restart", "reason": reason}),
        ),
        (
            "homelab_compose",
            json!({"service": PROJECT, "operation": "up", "reason": reason}),
        ),
        (
            "homelab_compose_remove",
            json!({"service": PROJECT, "operation": "down", "reason": reason}),
        ),
        (
            "homelab_compose_run",
            json!({"service": PROJECT, "compose_service": PROJECT, "argv": ["true"],
                   "reason": reason}),
        ),
        (
            "homelab_job_start",
            json!({"service": PROJECT, "compose_service": PROJECT, "argv": ["sleep", "1"],
                   "reason": reason}),
        ),
        (
            "homelab_job_remove",
            json!({"service": PROJECT, "job_id": "0123456789abcdef", "reason": reason}),
        ),
        (
            "homelab_docker_exec",
            json!({"service": PROJECT, "argv": ["true"], "reason": reason}),
        ),
        (
            "homelab_docker_copy_in",
            json!({"service": PROJECT, "path": "/tmp/x", "content": "hi", "reason": reason}),
        ),
        ("homelab_k3s_apply", json!({"app": "web", "reason": reason})),
        (
            "homelab_k3s_scale",
            json!({"workload": "media/web", "action": "restart", "reason": reason}),
        ),
        (
            "homelab_k3s_remove",
            json!({"app": "web", "reason": reason}),
        ),
        (
            "homelab_k3s_exec",
            json!({"pod": "media/web", "argv": ["true"], "reason": reason}),
        ),
        (
            "homelab_k3s_create",
            json!({"app": "blog", "namespace": "media", "image": "blog", "reason": reason}),
        ),
        (
            "homelab_k3s_pull",
            json!({"workload": "media/web", "reason": reason}),
        ),
        (
            "homelab_k3s_build",
            json!({"workload": "media/web", "service": PROJECT, "reason": reason}),
        ),
        (
            "homelab_k3s_copy_in",
            json!({"pod": "media/web", "path": "/tmp/x", "content": "hi", "reason": reason}),
        ),
        (
            "homelab_k3s_job_start",
            json!({"workload": "media/web", "argv": ["true"], "reason": reason}),
        ),
        (
            "homelab_k3s_job_remove",
            json!({"job": "media/web-job-1", "reason": reason}),
        ),
    ]
}

impl Fixture {
    /// `docker.exec` succeeds (exit 0, `fixed` on stdout).
    fn exec_runs(&self) {
        use hlctrl_priv::proto::docker_ops::ExecResult;
        use hlctrl_priv::proto::stream::STREAM_OUT;
        self.h
            .with_container_env(&[])
            .with_container_privileged(false);
        self.h.on_ctx::<DockerExec, _>(|ctx, _| {
            ctx.write_output(STREAM_OUT, b"fixed")?;
            Ok(ExecResult {
                exit_code: 0,
                timed_out: false,
                truncated: false,
                redactions: 0,
                scrub_incomplete: false,
            })
        });
    }

    /// `docker.exec` runs and ends with `exit_code` (and `timed_out`).
    fn exec_ends(&self, exit_code: i32, timed_out: bool) {
        use hlctrl_priv::proto::docker_ops::ExecResult;
        self.h
            .with_container_env(&[])
            .with_container_privileged(false);
        self.h.on_ctx::<DockerExec, _>(move |_, _| {
            Ok(ExecResult {
                exit_code,
                timed_out,
                truncated: false,
                redactions: 0,
                scrub_incomplete: false,
            })
        });
    }

    pub(super) fn executor(&self) -> crate::proposals::executor::ProposalExecutor {
        self.server.proposal_executor().expect("a store")
    }

    /// Propose `steps` as the grant: the proposal's id.
    async fn proposed(&self, steps: Value) -> i64 {
        let out = self.propose(&self.grant, proposal(steps)).await;
        assert!(out.get("error").is_none(), "{out}");
        out["proposal_id"].as_i64().unwrap()
    }

    pub(super) async fn read(&self, id: i64) -> crate::proposals::Proposal {
        self.server
            .proposal_store()
            .unwrap()
            .get(id)
            .await
            .unwrap()
            .unwrap()
    }

    /// Approve `id` as the owner and wait for its replay.
    async fn approve_and_run(&self, id: i64) -> crate::proposals::Proposal {
        self.executor()
            .approve(id, OWNER)
            .await
            .expect("approve")
            .await
            .expect("replay task");
        self.read(id).await
    }

    /// Capture `tool` with `args` as the grant: the step's digest.
    async fn captured_digest(&self, tool: &str, args: &Value) -> String {
        let sink = Arc::new(approval::CaptureSink::default());
        dispatch::dispatch(
            &self.server,
            self.grant.clone(),
            tool,
            args.as_object().unwrap().clone(),
            ProposalMode::Capture(Arc::clone(&sink)),
        )
        .await
        .expect("dispatch");
        sink.request().expect("captured").digest()
    }

    /// Replay `tool` with `args` as `who`, expecting `digest`.
    async fn replay(
        &self,
        who: &Principal,
        tool: &str,
        args: &Value,
        digest: &str,
    ) -> (Outcome, Arc<ReplaySink>) {
        let sink = Arc::new(ReplaySink::new(1, 0, digest.to_string(), OWNER.to_string()));
        let out = dispatch::dispatch(
            &self.server,
            who.clone(),
            tool,
            args.as_object().unwrap().clone(),
            ProposalMode::Replay(Arc::clone(&sink)),
        )
        .await
        .expect("dispatch");
        (out, sink)
    }

    fn grant_id(&self) -> grants::GrantId {
        match &self.grant {
            Principal::Grant(g) => g.id.clone(),
            Principal::Operator { .. } => unreachable!(),
        }
    }

    /// The container the exec resolves to is another one now.
    fn move_the_container(&self) {
        self.rows.lock().unwrap()[0].name = format!("{PROJECT}-{PROJECT}-2");
    }
}

fn step_states(p: &crate::proposals::Proposal) -> Vec<StepState> {
    p.steps.iter().map(|s| s.state).collect()
}

fn exec_step(argv: &[&str]) -> Value {
    json!({"tool": "homelab_docker_exec",
           "args": {"service": PROJECT, "argv": argv, "reason": "the fix"}})
}

/// THE replay invariant: for every proposable tool, a replay whose digest
/// is not the captured one stops before it acts (no mutating op, no lock),
/// the digest it found being the capture's (recomputed, not read back); and
/// one whose digest is the captured one goes on.
#[tokio::test]
async fn a_replay_of_every_proposable_tool_is_checked_before_it_acts() {
    let cases = proposable_cases();
    let covered: std::collections::BTreeSet<&str> = cases.iter().map(|(t, _)| *t).collect();
    let proposable: std::collections::BTreeSet<&str> =
        approval::PROPOSABLE.iter().copied().collect();
    assert_eq!(covered, proposable, "every proposable tool has a case");
    for (tool, args) in cases {
        let f = fixture().await;
        let digest = f.captured_digest(tool, &args).await;
        let bogus = format!("sha256:{}", "0".repeat(64));
        let (out, sink) = f.replay(&f.grant, tool, &args, &bogus).await;
        match &out {
            Outcome::Answered { body, .. } => {
                assert_eq!(body["error"], "approval_stale", "{tool}: {body}")
            }
            other => panic!("{tool}: {other:?}"),
        }
        assert_eq!(
            sink.verdict(),
            Some(ReplayVerdict::Stale {
                current: digest.clone()
            }),
            "{tool}"
        );
        assert!(f.mutations().is_empty(), "{tool}: {:?}", f.mutations());
        assert!(f.h.sessions().is_empty(), "{tool}: {:?}", f.h.sessions());
        // The captured digest goes on, past the check to the op (which the
        // fixture's helper runs or refuses).
        let (_, sink) = f.replay(&f.grant, tool, &args, &digest).await;
        assert_eq!(sink.verdict(), Some(ReplayVerdict::Matched), "{tool}");
    }
}

/// A replay is a grant's call of a proposable tool: the service refuses one
/// as an operator, or of any other tool, before anything runs.
#[tokio::test]
async fn a_replay_outside_a_grant_or_the_proposable_tools_is_refused() {
    let f = fixture().await;
    let args = restart_step()["args"].clone();
    let digest = f.captured_digest("homelab_compose", &args).await;
    let (out, sink) = f
        .replay(&operator(), "homelab_compose", &args, &digest)
        .await;
    match out {
        Outcome::Answered { body, .. } => assert_eq!(body["error"], "invalid_input", "{body}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(sink.verdict(), None);
    let (out, sink) = f
        .replay(&f.grant, "homelab_file_write", &json!({}), &digest)
        .await;
    if let Outcome::Answered { body, .. } = out {
        assert_eq!(body["error"], "invalid_input", "{body}");
    }
    assert_eq!(sink.verdict(), None);
    assert!(f.mutations().is_empty());
}

/// propose -> approve -> replay runs exactly the proposed op, once, as the
/// grant; the proposal and its step are done with the tool's answer.
#[tokio::test]
async fn an_approved_proposal_runs_its_step_exactly_once() {
    let f = fixture().await;
    let id = f.proposed(json!([restart_step()])).await;
    assert!(f.mutations().is_empty());
    let p = f.approve_and_run(id).await;
    assert_eq!(p.state, ProposalState::Done, "{p:?}");
    assert_eq!(p.decided_by.as_deref(), Some(OWNER));
    assert!(p.decided_at.is_some());
    assert_eq!(step_states(&p), [StepState::Done]);
    assert_eq!(p.steps[0].result.as_ref().unwrap()["ok"], true, "{p:?}");
    assert_eq!(p.result.as_ref().unwrap()["outcome"], "done", "{p:?}");
    assert_eq!(f.mutations(), [Method::ComposeRun]);
    // Approving again is refused: it was decided.
    let again = f.executor().approve(id, OWNER).await.unwrap_err();
    assert!(
        matches!(
            again,
            DecideError::NotPending {
                state: ProposalState::Done,
                ..
            }
        ),
        "{again:?}"
    );
    assert_eq!(f.mutations(), [Method::ComposeRun]);
}

/// Steps run in order; each records its own result.
#[tokio::test]
async fn a_multi_step_proposal_runs_in_order() {
    let f = fixture().await;
    f.exec_runs();
    let id = f
        .proposed(json!([exec_step(&["/fix.sh"]), restart_step()]))
        .await;
    let p = f.approve_and_run(id).await;
    assert_eq!(p.state, ProposalState::Done, "{p:?}");
    assert_eq!(step_states(&p), [StepState::Done, StepState::Done]);
    assert_eq!(
        p.steps[0].result.as_ref().unwrap()["stdout"],
        "fixed",
        "{p:?}"
    );
    assert_eq!(f.mutations(), [Method::DockerExec, Method::ComposeRun]);
}

/// A step that fails stops the proposal there: later steps are skipped,
/// earlier ones stay done, nothing is rolled back.
#[tokio::test]
async fn a_failure_in_the_middle_skips_the_rest_and_rolls_nothing_back() {
    let f = fixture().await; // its docker.exec is refused
    f.h.with_container_env(&[]).with_container_privileged(false);
    let up = json!({"tool": "homelab_compose",
                    "args": {"service": PROJECT, "operation": "up", "reason": "r"}});
    let id = f
        .proposed(json!([restart_step(), exec_step(&["/fix.sh"]), up]))
        .await;
    let p = f.approve_and_run(id).await;
    assert_eq!(p.state, ProposalState::Failed, "{p:?}");
    assert_eq!(p.failed_step, Some(1));
    assert_eq!(
        step_states(&p),
        [StepState::Done, StepState::Failed, StepState::Skipped]
    );
    assert!(p.steps[1].result.as_ref().unwrap()["error"].is_string());
    assert!(p.steps[2].result.is_none());
    let result = p.result.unwrap();
    assert_eq!(result["outcome"], "failed");
    assert_eq!(result["failed_step"], 1);
    // The restart ran once, the up never, and nothing undid the restart.
    assert_eq!(f.mutations(), [Method::ComposeRun, Method::DockerExec]);
}

/// A command that ran and exited non-zero, or timed out, fails its step: the
/// later steps are skipped and never sent.
#[tokio::test]
async fn a_command_that_exits_non_zero_or_times_out_fails_its_step() {
    for (exit_code, timed_out) in [(1, false), (0, true)] {
        let f = fixture().await;
        f.exec_ends(exit_code, timed_out);
        let id = f
            .proposed(json!([exec_step(&["/fix.sh"]), restart_step()]))
            .await;
        let p = f.approve_and_run(id).await;
        assert_eq!(p.state, ProposalState::Failed, "{exit_code} {p:?}");
        assert_eq!(p.failed_step, Some(0), "{exit_code}");
        assert_eq!(step_states(&p), [StepState::Failed, StepState::Skipped]);
        let r = p.steps[0].result.as_ref().unwrap();
        assert_eq!(r["error"], "command_failed", "{r}");
        assert_eq!(r["exit_code"], exit_code, "{r}");
        assert_eq!(r["timed_out"], timed_out, "{r}");
        assert_eq!(p.result.unwrap()["reason"], "command_failed");
        assert_eq!(f.mutations(), [Method::DockerExec], "the restart never ran");
    }
}

/// A stored spec that cannot be read is permanent, not an outage: the
/// proposal fails cleanly, every step skipped.
#[tokio::test]
async fn an_unreadable_grant_fails_the_proposal_and_is_not_an_outage() {
    let f = fixture().await;
    let id = f.proposed(json!([restart_step()])).await;
    let db = Arc::clone(f.server.store.as_ref().unwrap());
    db.call(|c| {
        c.execute("UPDATE grants SET spec = 'not json'", [])?;
        Ok::<_, store::StoreError>(())
    })
    .await
    .unwrap();
    let p = f.approve_and_run(id).await;
    assert_eq!(p.state, ProposalState::Failed, "{p:?}");
    assert_eq!(step_states(&p), [StepState::Skipped]);
    assert_eq!(p.result.unwrap()["reason"]["error"], "grant_unavailable");
    assert!(f.mutations().is_empty(), "{:?}", f.mutations());
}

/// A store that cannot answer is not a grant that is gone: after one retry
/// the proposal is settled `interrupted` (nothing ran, the steps are as they
/// were) and its finish is reported.
#[tokio::test]
async fn a_grant_store_error_interrupts_the_proposal_and_reports_it() {
    use crate::proposals::executor::{ProposalEvent, ProposalEvents};
    #[derive(Default)]
    struct Heard(std::sync::Mutex<Vec<(ProposalEvent, ProposalState)>>);
    impl ProposalEvents for Heard {
        fn notify(&self, event: ProposalEvent, p: &crate::proposals::Proposal) {
            self.0.lock().unwrap().push((event, p.state));
        }
    }
    let mut f = fixture().await;
    let heard = Arc::new(Heard::default());
    f.server.proposal_events = heard.clone();
    let id = f.proposed(json!([restart_step()])).await;
    let db = Arc::clone(f.server.store.as_ref().unwrap());
    db.call(|c| {
        c.execute(
            "ALTER TABLE grants RENAME COLUMN revoke_reason TO revoke_note",
            [],
        )?;
        Ok::<_, store::StoreError>(())
    })
    .await
    .unwrap();
    let p = f.approve_and_run(id).await;
    assert_eq!(p.state, ProposalState::Interrupted, "{p:?}");
    assert_eq!(step_states(&p), [StepState::Pending]);
    let result = p.result.unwrap();
    assert_eq!(result["outcome"], "interrupted", "{result}");
    assert_eq!(result["reason"]["error"], "grant_store_unavailable");
    assert!(f.mutations().is_empty(), "{:?}", f.mutations());
    assert_eq!(
        heard.0.lock().unwrap().last().copied(),
        Some((ProposalEvent::Finished, ProposalState::Interrupted))
    );
    // Nothing is left for the startup sweep.
    assert!(f.executor().sweep_startup().await.unwrap().is_empty());
}

/// The world moved after the proposal (the container the exec resolves to
/// is another now): the step is stale, nothing ran.
#[tokio::test]
async fn a_target_that_moved_before_the_approval_is_stale_and_nothing_runs() {
    let f = fixture().await;
    f.exec_runs();
    let id = f.proposed(json!([exec_step(&["/fix.sh"])])).await;
    f.move_the_container();
    let p = f.approve_and_run(id).await;
    assert_eq!(p.state, ProposalState::Failed, "{p:?}");
    assert_eq!(p.failed_step, Some(0));
    assert_eq!(step_states(&p), [StepState::Stale]);
    let r = p.steps[0].result.as_ref().unwrap();
    assert_eq!(r["error"], "approval_stale", "{r}");
    assert_ne!(r["current_digest"], r["approved_digest"], "{r}");
    assert_eq!(p.result.unwrap()["reason"], "approval_stale");
    assert!(f.mutations().is_empty(), "{:?}", f.mutations());
}

/// Drift found mid-sequence stops there: the earlier step stays done, the
/// drifted one is stale and the later ones never run.
#[tokio::test]
async fn drift_mid_sequence_stops_at_the_drifted_step() {
    use hlctrl_priv::proto::docker_ops::{ComposeRun, ExitResult};
    let f = fixture().await;
    f.exec_runs();
    let id = f
        .proposed(json!([
            restart_step(),
            exec_step(&["/fix.sh"]),
            restart_step()
        ]))
        .await;
    // The restart recreates the container under another name.
    let rows = Arc::clone(&f.rows);
    f.h.on::<ComposeRun, _>(move |_| {
        rows.lock().unwrap()[0].name = format!("{PROJECT}-{PROJECT}-2");
        Ok(ExitResult {
            exit_code: 0,
            redactions: 0,
        })
    });
    let p = f.approve_and_run(id).await;
    assert_eq!(p.state, ProposalState::Failed, "{p:?}");
    assert_eq!(p.failed_step, Some(1));
    assert_eq!(
        step_states(&p),
        [StepState::Done, StepState::Stale, StepState::Skipped]
    );
    assert_eq!(f.mutations(), [Method::ComposeRun], "the exec never ran");
}

/// A grant revoked or expired between the proposal and the approval
/// replays nothing.
#[tokio::test]
async fn a_grant_revoked_or_expired_since_the_proposal_runs_nothing() {
    for how in ["revoked", "expired"] {
        let f = fixture().await;
        let id = f.proposed(json!([restart_step(), restart_step()])).await;
        let gid = f.grant_id();
        let db = Arc::clone(f.server.store.as_ref().unwrap());
        if how == "revoked" {
            grants::GrantStore::new(Arc::clone(&db))
                .revoke(&gid, "operator", Some("done with it"))
                .await
                .unwrap();
        } else {
            let key = gid.as_str().to_string();
            db.call(move |c| {
                c.execute("UPDATE grants SET expires_at = 1 WHERE id = ?1", [key])?;
                Ok::<_, store::StoreError>(())
            })
            .await
            .unwrap();
        }
        let p = f.approve_and_run(id).await;
        assert_eq!(p.state, ProposalState::Failed, "{how}: {p:?}");
        assert_eq!(p.failed_step, None, "{how}");
        assert_eq!(
            step_states(&p),
            [StepState::Skipped, StepState::Skipped],
            "{how}"
        );
        assert_eq!(
            p.result.unwrap()["reason"]["error"],
            format!("grant_{how}"),
            "{how}"
        );
        assert!(f.mutations().is_empty(), "{how}: {:?}", f.mutations());
    }
}

/// A grant edited between the proposal and the approval so that the op is
/// no longer its own fails closed at that step.
#[tokio::test]
async fn a_step_the_edited_grant_no_longer_allows_fails_closed() {
    let f = fixture().await;
    let id = f.proposed(json!([restart_step()])).await;
    let narrowed: grants::GrantSpec = serde_json::from_value(json!({"allow": [
        {"ops": ["compose.start"],
         "target": {"type": "project", "node": NODE, "project": PROJECT}},
        {"ops": ["proposal.create", "proposal.list", "proposal.read"],
         "target": {"type": "global"}},
    ]}))
    .unwrap();
    let gs = grants::GrantStore::new(Arc::clone(f.server.store.as_ref().unwrap()));
    let before = gs.show(&f.grant_id()).await.unwrap();
    let hash = grants::SpecHash::parse(&before.spec_hash).unwrap();
    gs.update(&f.grant_id(), narrowed, &hash)
        .await
        .expect("update");
    let p = f.approve_and_run(id).await;
    assert_eq!(p.state, ProposalState::Failed, "{p:?}");
    assert_eq!(p.failed_step, Some(0));
    assert_eq!(step_states(&p), [StepState::Failed]);
    assert!(f.mutations().is_empty(), "{:?}", f.mutations());
}

/// A grant narrowed to the proposal ops no longer sees the step's tool: the
/// step fails before the tool runs, and the refusal's audit row still names
/// the owner who approved it.
#[tokio::test]
async fn a_step_whose_tool_the_grant_no_longer_sees_fails_and_is_audited() {
    let f = fixture().await;
    let id = f.proposed(json!([restart_step()])).await;
    let narrowed: grants::GrantSpec = serde_json::from_value(json!({"allow": [
        {"ops": ["proposal.create", "proposal.list", "proposal.read"],
         "target": {"type": "global"}},
    ]}))
    .unwrap();
    let gs = grants::GrantStore::new(Arc::clone(f.server.store.as_ref().unwrap()));
    let before = gs.show(&f.grant_id()).await.unwrap();
    let hash = grants::SpecHash::parse(&before.spec_hash).unwrap();
    gs.update(&f.grant_id(), narrowed, &hash)
        .await
        .expect("update");
    let p = f.approve_and_run(id).await;
    assert_eq!(p.state, ProposalState::Failed, "{p:?}");
    assert_eq!(step_states(&p), [StepState::Failed]);
    assert_eq!(
        p.steps[0].result.as_ref().unwrap()["error"],
        "rejected",
        "{p:?}"
    );
    assert!(f.mutations().is_empty(), "{:?}", f.mutations());
    let rows = f
        .server
        .audit_log()
        .unwrap()
        .list(audit::AuditQuery {
            tool: Some("homelab_compose".into()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap()
        .entries;
    let refused = rows
        .iter()
        .map(|e| &e.record)
        .find(|r| r.decision == audit::AuditDecision::Deny)
        .expect("the refusal's row");
    assert_eq!(refused.approver.as_deref(), Some(OWNER), "{refused:?}");
}

/// Two approvals, or an approval and a denial, racing for one proposal:
/// exactly one wins, and the proposal runs at most once.
#[tokio::test]
async fn racing_decisions_have_exactly_one_winner() {
    let f = fixture().await;
    let id = f.proposed(json!([restart_step()])).await;
    let (e1, e2) = (f.executor(), f.executor());
    let (a, b) = tokio::join!(e1.approve(id, OWNER), e2.approve(id, "someone"));
    let won: Vec<_> = [a, b].into_iter().filter_map(Result::ok).collect();
    assert_eq!(won.len(), 1);
    for h in won {
        h.await.unwrap();
    }
    assert_eq!(f.mutations(), [Method::ComposeRun]);

    let g = fixture().await;
    let id = g.proposed(json!([restart_step()])).await;
    let (e1, e2) = (g.executor(), g.executor());
    let (a, d) = tokio::join!(e1.approve(id, OWNER), e2.deny(id, OWNER, Some("not now")));
    assert!(a.is_ok() != d.is_ok(), "exactly one: {a:?} {d:?}");
    let ran = match a {
        Ok(h) => {
            h.await.unwrap();
            1
        }
        Err(e) => {
            assert!(matches!(e, DecideError::NotPending { .. }), "{e:?}");
            0
        }
    };
    assert_eq!(g.mutations().len(), ran);
}

/// A denial records who and why, and nothing runs; a decided proposal
/// cannot be decided again.
#[tokio::test]
async fn a_denial_records_its_reason_and_runs_nothing() {
    let f = fixture().await;
    let id = f.proposed(json!([restart_step()])).await;
    let bad = f
        .executor()
        .deny(id, OWNER, Some("esc\u{1b}[1m"))
        .await
        .unwrap_err();
    assert!(matches!(bad, DecideError::Invalid(_)), "{bad:?}");
    f.executor()
        .deny(id, OWNER, Some("restart it by hand"))
        .await
        .unwrap();
    let p = f.read(id).await;
    assert_eq!(p.state, ProposalState::Denied);
    assert_eq!(p.decided_by.as_deref(), Some(OWNER));
    assert_eq!(p.deny_reason.as_deref(), Some("restart it by hand"));
    assert!(matches!(
        f.executor().approve(id, OWNER).await.unwrap_err(),
        DecideError::NotPending {
            state: ProposalState::Denied,
            ..
        }
    ));
    assert!(matches!(
        f.executor().deny(id, OWNER, None).await.unwrap_err(),
        DecideError::NotPending { .. }
    ));
    assert!(matches!(
        f.executor().approve(id + 100, OWNER).await.unwrap_err(),
        DecideError::NotFound { .. }
    ));
    assert!(f.mutations().is_empty());
}

/// Approval is refused while proposals are off.
#[tokio::test]
async fn nothing_is_approved_while_proposals_are_off() {
    let f = fixture().await;
    let id = f.proposed(json!([restart_step()])).await;
    f.server
        .policy
        .replace(policy::PolicyConfig::from_yaml("proposals:\n  enabled: false\n").unwrap());
    let e = f.executor().approve(id, OWNER).await.unwrap_err();
    assert!(matches!(e, DecideError::Disabled), "{e:?}");
    assert_eq!(f.read(id).await.state, ProposalState::Pending);
}

/// The replayed call's audit row names the grant that proposed it and the
/// owner who approved it; each decision has its own row with the approver.
#[tokio::test]
async fn a_replayed_call_is_audited_with_its_proposer_and_approver() {
    let f = fixture().await;
    let id = f.proposed(json!([restart_step()])).await;
    f.approve_and_run(id).await;
    let log = f.server.audit_log().unwrap();
    let rows = log
        .list(audit::AuditQuery {
            tool: Some("homelab_compose".into()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap()
        .entries;
    let replayed: Vec<_> = rows
        .iter()
        .map(|e| &e.record)
        .filter(|r| r.approver.is_some())
        .collect();
    assert_eq!(replayed.len(), 1, "{rows:?}");
    let r = replayed[0];
    assert_eq!(r.approver.as_deref(), Some(OWNER));
    assert_eq!(r.principal, f.grant.audit_name());
    assert_eq!(r.grant_id.as_deref(), Some(f.grant_id().as_str()));
    assert_eq!(r.decision, audit::AuditDecision::Allow);
    assert_eq!(r.op.as_deref(), Some("compose.restart"));
    assert_eq!(r.reason, None, "it ran: {r:?}");
    let decisions = log
        .list(audit::AuditQuery {
            tool: Some("homelab_propose".into()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap()
        .entries;
    let approvals: Vec<_> = decisions
        .iter()
        .map(|e| &e.record)
        .filter(|r| r.op.as_deref() == Some("approval"))
        .collect();
    assert_eq!(approvals.len(), 1, "{decisions:?}");
    assert_eq!(approvals[0].approver.as_deref(), Some(OWNER));
    assert_eq!(approvals[0].principal, f.grant.audit_name());
    assert_eq!(approvals[0].decision, audit::AuditDecision::Allow);
}

/// A stale replay's row says it did not run.
#[tokio::test]
async fn a_stale_replay_is_audited_as_not_run() {
    let f = fixture().await;
    f.exec_runs();
    let id = f.proposed(json!([exec_step(&["/fix.sh"])])).await;
    f.move_the_container();
    f.approve_and_run(id).await;
    let rows = f
        .server
        .audit_log()
        .unwrap()
        .list(audit::AuditQuery {
            tool: Some("homelab_docker_exec".into()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap()
        .entries;
    let r = rows
        .iter()
        .map(|e| &e.record)
        .find(|r| r.approver.is_some())
        .expect("the replay's row");
    assert!(
        r.reason
            .as_deref()
            .is_some_and(|s| s.contains("stale") && s.contains("did not run")),
        "{r:?}"
    );
}

/// At startup an approved or executing proposal is interrupted and nothing
/// runs; past `pending_ttl` a pending one expires, by the sweep or when the
/// owner tries to approve it.
#[tokio::test]
async fn the_sweeps_interrupt_held_and_expire_old_proposals() {
    let f = fixture_with("proposals:\n  pending_ttl: 30s\n").await;
    let store = f.server.proposal_store().unwrap();
    let held = f.proposed(json!([restart_step()])).await;
    store
        .transition(
            held,
            ProposalState::Pending,
            ProposalState::Approved,
            Default::default(),
        )
        .await
        .unwrap();
    store
        .transition(
            held,
            ProposalState::Approved,
            ProposalState::Executing,
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(f.executor().sweep_startup().await.unwrap(), [held]);
    assert_eq!(f.read(held).await.state, ProposalState::Interrupted);

    let mut old = proposal(json!([restart_step()]));
    old["dedupe_key"] = json!("a");
    let old = f.propose(&f.grant, old).await["proposal_id"]
        .as_i64()
        .unwrap();
    let later = jiff::Timestamp::now() + jiff::SignedDuration::from_secs(31);
    let aged = crate::proposals::ProposalStore::with_clock(
        Arc::clone(f.server.store.as_ref().unwrap()),
        Arc::new(move || later),
    );
    // Not yet on the real clock.
    assert!(f.executor().sweep_expired().await.unwrap().is_empty());
    let late = f.executor().with_store(aged);
    assert_eq!(late.sweep_expired().await.unwrap(), [old]);
    assert_eq!(f.read(old).await.state, ProposalState::Expired);
    // One the sweep has not reached yet expires when the owner approves it.
    let mut next = proposal(json!([restart_step()]));
    next["dedupe_key"] = json!("b");
    let next = f.propose(&f.grant, next).await["proposal_id"]
        .as_i64()
        .unwrap();
    let e = late.approve(next, OWNER).await.unwrap_err();
    assert!(matches!(e, DecideError::Expired { .. }), "{e:?}");
    assert_eq!(f.read(next).await.state, ProposalState::Expired);
    assert!(f.mutations().is_empty());
}

/// The events seam hears each change, with the proposal as stored.
#[tokio::test]
async fn the_events_seam_hears_every_change() {
    use crate::proposals::executor::{ProposalEvent, ProposalEvents};
    #[derive(Default)]
    struct Heard(std::sync::Mutex<Vec<(ProposalEvent, ProposalState)>>);
    impl ProposalEvents for Heard {
        fn notify(&self, event: ProposalEvent, p: &crate::proposals::Proposal) {
            self.0.lock().unwrap().push((event, p.state));
        }
    }
    let mut f = fixture().await;
    let heard = Arc::new(Heard::default());
    f.server.proposal_events = heard.clone();
    let a = f.proposed(json!([restart_step()])).await;
    f.approve_and_run(a).await;
    let b = f.proposed(json!([restart_step()])).await;
    f.executor().deny(b, OWNER, None).await.unwrap();
    assert_eq!(
        *heard.0.lock().unwrap(),
        [
            (ProposalEvent::Created, ProposalState::Pending),
            (ProposalEvent::Approved, ProposalState::Approved),
            (ProposalEvent::Finished, ProposalState::Done),
            (ProposalEvent::Created, ProposalState::Pending),
            (ProposalEvent::Denied, ProposalState::Denied),
        ]
    );
}
