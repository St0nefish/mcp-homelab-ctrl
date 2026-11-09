//! The compose verbs a lifecycle runs: `hlctrl-compose` owns them (its
//! streaming dispatch and per-node semaphore), and core cannot depend on
//! it, so they come in through [`ComposeStep`].

use std::sync::Mutex;

use async_trait::async_trait;
use hlctrl_priv::proto::docker_ops::ComposeVerb;
use hlctrl_priv::proto::types::{ProjectName, ServiceName};
use serde_json::Value;

use crate::error::{HlError, Result};

/// Run one compose verb on one project of a node.
#[async_trait]
pub trait ComposeStep: Send + Sync {
    /// `verb` on `project` of `node`, limited to `services` when not empty.
    /// The detail is what the journal shows for the step.
    ///
    /// # Errors
    ///
    /// The run's: a non-zero exit, a refusal, a transport failure.
    async fn run(
        &self,
        node: &str,
        project: &ProjectName,
        verb: ComposeVerb,
        services: &[ServiceName],
    ) -> Result<Value>;
}

/// A [`ComposeStep`] that records its calls and fails the verbs it is told
/// to: what the lifecycle tests use.
/// One recorded compose run: node, project, verb, services.
pub type ComposeCall = (String, String, ComposeVerb, Vec<String>);

#[derive(Default)]
pub struct RecordingCompose {
    calls: Mutex<Vec<ComposeCall>>,
    fail: Mutex<Vec<ComposeVerb>>,
}

impl RecordingCompose {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fail every later run of `verb`.
    pub fn fail_on(&self, verb: ComposeVerb) {
        self.fail
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(verb);
    }

    /// Every call: node, project, verb, services.
    pub fn calls(&self) -> Vec<ComposeCall> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[async_trait]
impl ComposeStep for RecordingCompose {
    async fn run(
        &self,
        node: &str,
        project: &ProjectName,
        verb: ComposeVerb,
        services: &[ServiceName],
    ) -> Result<Value> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).push((
            node.to_string(),
            project.to_string(),
            verb,
            services.iter().map(ToString::to_string).collect(),
        ));
        if self
            .fail
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&verb)
        {
            return Err(HlError::Compose(format!("{verb:?} failed (test)")));
        }
        Ok(Value::Null)
    }
}
