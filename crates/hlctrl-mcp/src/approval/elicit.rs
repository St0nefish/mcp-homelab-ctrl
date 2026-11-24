//! The elicitation gate: one form elicitation with the server's summary as
//! its message and one required boolean field. Only `accept` with
//! `approve: true` approves; `decline`, `cancel`, an `accept` without
//! `content` (or without a boolean `approve`, or with `false`) and a retry
//! that carries no answer all refuse. A decline, a cancel and an accept that
//! does not approve are final: no other gate is tried.
//!
//! The server holds no session and cannot send the client a request, so the
//! form reaches the human as the call's own result: the call returns an
//! `InputRequiredResult` ([`input_required`]) and the client retries it with
//! the answer ([`answer_of`]). Nothing waits on the server; how long the
//! human has to answer is `pending_ttl`, the life of the held call.

use rmcp::model::{
    ElicitRequest, ElicitRequestParams, ElicitResult, ElicitationAction, ElicitationSchema,
    InputRequest, InputRequests, InputRequiredResult, InputResponses,
};

/// The form's one field.
pub const APPROVE_FIELD: &str = "approve";

/// What the human answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Approved,
    /// `accept` with `approve: false`.
    NotApproved,
    Declined,
    Cancelled,
    /// `accept` without content, or without a boolean `approve`; or a retry
    /// with no answer to the form.
    NoContent,
    /// An action this build does not know.
    Failed,
}

impl Answer {
    /// The answer as the audit row and `approval_declined` spell it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Answer::Approved => "approved",
            Answer::NotApproved => "not_approved",
            Answer::Declined => "declined",
            Answer::Cancelled => "cancelled",
            Answer::NoContent => "no_content",
            Answer::Failed => "failed",
        }
    }
}

/// The answer an elicitation result carries.
pub fn judge(action: ElicitationAction, content: Option<&serde_json::Value>) -> Answer {
    match action {
        ElicitationAction::Decline => Answer::Declined,
        ElicitationAction::Cancel => Answer::Cancelled,
        ElicitationAction::Accept => match content.and_then(|c| c.get(APPROVE_FIELD)) {
            Some(serde_json::Value::Bool(true)) => Answer::Approved,
            Some(serde_json::Value::Bool(false)) => Answer::NotApproved,
            _ => Answer::NoContent,
        },
        // An action this build does not know approves nothing.
        _ => Answer::Failed,
    }
}

/// The form: one required boolean.
fn schema() -> ElicitationSchema {
    ElicitationSchema::builder()
        .required_bool_with(APPROVE_FIELD, |b| {
            b.title("Approve this change")
                .description("Run the call described above")
        })
        .build_unchecked()
}

/// The key of the form in an `InputRequiredResult`'s `inputRequests`, and of
/// its answer in the retry's `inputResponses`.
pub const INPUT_KEY: &str = "approve";

/// The ask of a call that needs the human: the form, returned in place of the
/// call's result. `approval_id` is the `requestState` the retry echoes (the
/// id of the held call, see [`super::pending`]).
pub fn input_required(summary: &str, approval_id: &str) -> InputRequiredResult {
    let form = ElicitRequest::new(ElicitRequestParams::FormElicitationParams {
        meta: None,
        message: summary.to_string(),
        requested_schema: schema(),
    });
    let mut requests = InputRequests::new();
    requests.insert(INPUT_KEY.to_string(), InputRequest::Elicitation(form));
    InputRequiredResult::new(Some(requests), Some(approval_id.to_string()))
}

/// The human's answer a retry carries: [`Answer::NoContent`] when the retry
/// has none for the form, or one that is not an elicitation result.
pub fn answer_of(responses: Option<&InputResponses>) -> Answer {
    let Some(raw) = responses.and_then(|r| r.get(INPUT_KEY)) else {
        return Answer::NoContent;
    };
    match serde_json::from_value::<ElicitResult>(raw.clone()) {
        Ok(r) => judge(r.action, r.content.as_ref()),
        Err(_) => Answer::NoContent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_accept_with_true_approves() {
        use ElicitationAction::*;
        assert_eq!(
            judge(Accept, Some(&json!({"approve": true}))),
            Answer::Approved
        );
        assert_eq!(
            judge(Accept, Some(&json!({"approve": false}))),
            Answer::NotApproved
        );
        assert_eq!(
            judge(Accept, Some(&json!({"approve": "true"}))),
            Answer::NoContent
        );
        assert_eq!(judge(Accept, Some(&json!({}))), Answer::NoContent);
        assert_eq!(judge(Accept, None), Answer::NoContent);
        assert_eq!(
            judge(Decline, Some(&json!({"approve": true}))),
            Answer::Declined
        );
        assert_eq!(
            judge(Cancel, Some(&json!({"approve": true}))),
            Answer::Cancelled
        );
    }

    /// The ask carries the summary, a one-boolean form and the id the retry
    /// echoes.
    #[test]
    fn the_ask_is_the_summary_and_a_one_boolean_form() {
        let ask = serde_json::to_value(input_required("summary text", "abc123")).unwrap();
        assert_eq!(ask["requestState"], "abc123");
        let form = &ask["inputRequests"][INPUT_KEY];
        assert_eq!(form["method"], "elicitation/create");
        assert_eq!(form["params"]["message"], "summary text");
        let schema = &form["params"]["requestedSchema"];
        assert_eq!(schema["required"], json!(["approve"]));
        assert_eq!(schema["properties"]["approve"]["type"], "boolean");
    }

    #[test]
    fn each_kind_of_answer_is_judged_from_the_retry() {
        let answer = |v: serde_json::Value| {
            let mut r = InputResponses::new();
            r.insert(INPUT_KEY.to_string(), v);
            answer_of(Some(&r))
        };
        assert_eq!(
            answer(json!({"action": "accept", "content": {"approve": true}})),
            Answer::Approved
        );
        assert_eq!(
            answer(json!({"action": "accept", "content": {"approve": false}})),
            Answer::NotApproved
        );
        assert_eq!(answer(json!({"action": "accept"})), Answer::NoContent);
        assert_eq!(answer(json!({"action": "decline"})), Answer::Declined);
        assert_eq!(answer(json!({"action": "cancel"})), Answer::Cancelled);
        assert_eq!(answer(json!("nonsense")), Answer::NoContent);
        assert_eq!(answer_of(None), Answer::NoContent);
        assert_eq!(answer_of(Some(&InputResponses::new())), Answer::NoContent);
    }
}
