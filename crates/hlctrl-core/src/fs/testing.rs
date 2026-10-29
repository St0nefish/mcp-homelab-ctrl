//! Test runners for the storage surface: a [`FakeHelper`] behind which some
//! nodes cannot be reached.

use std::sync::Arc;

use crate::error::{HlError, SshError};
use crate::priv_client::testing::FakeHelper;
use crate::priv_client::{HelloCell, PolicyCell, PrivClient, PrivTransport};
use crate::remote_cmd::RemoteCmd;
use crate::ssh::{SshOutput, SshRunner};

/// A transport whose node is down: every connection is `unreachable`, as a
/// powered-off node's is.
pub(crate) struct Down(pub String);

#[async_trait::async_trait]
impl PrivTransport for Down {
    async fn connect(&self) -> Result<crate::priv_client::HelperConn, HlError> {
        Err(SshError::connection(&self.0, "connection refused").into())
    }

    async fn hello_cache(&self) -> Result<Arc<HelloCell>, HlError> {
        Ok(Arc::new(HelloCell::new()))
    }

    async fn policy_cache(&self) -> Result<Arc<PolicyCell>, HlError> {
        Ok(Arc::new(PolicyCell::new()))
    }
}

/// A helper per host, with the hosts in `down` unreachable.
pub(crate) struct Hosts {
    pub helpers: Vec<(String, FakeHelper)>,
    /// The helper of every host not in `helpers`.
    pub helper: FakeHelper,
    pub down: Vec<String>,
}

impl Hosts {
    /// `helper` for every host but those in `down`.
    pub fn with_down(helper: &FakeHelper, down: &[&str]) -> Arc<dyn SshRunner> {
        Self::per_host(helper, &[], down)
    }

    /// The helper `helpers` names for a host, `helper` for any other, and
    /// the hosts in `down` unreachable.
    pub fn per_host(
        helper: &FakeHelper,
        helpers: &[(&str, &FakeHelper)],
        down: &[&str],
    ) -> Arc<dyn SshRunner> {
        Arc::new(Self {
            helpers: helpers
                .iter()
                .map(|(h, f)| (h.to_string(), (*f).clone()))
                .collect(),
            helper: helper.clone(),
            down: down.iter().map(ToString::to_string).collect(),
        })
    }

    fn helper_of(&self, host: &str) -> &FakeHelper {
        self.helpers
            .iter()
            .find(|(h, _)| h == host)
            .map_or(&self.helper, |(_, f)| f)
    }
}

#[async_trait::async_trait]
impl SshRunner for Hosts {
    async fn run_remote(
        &self,
        host: &str,
        user: &str,
        command: &RemoteCmd,
    ) -> Result<SshOutput, SshError> {
        self.helper_of(host).run_remote(host, user, command).await
    }

    fn priv_client(&self, host: &str, user: &str) -> PrivClient {
        if self.down.iter().any(|d| d == host) {
            PrivClient::new(host, Arc::new(Down(host.to_string())))
        } else {
            self.helper_of(host).priv_client(host, user)
        }
    }
}
