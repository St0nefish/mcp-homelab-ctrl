use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use crate::ssh::{CommandRunner, SshClient};

#[derive(Clone)]
pub struct MockResponse {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

#[derive(Clone)]
pub struct MockCommandRunner {
    pub responses: Arc<Mutex<Vec<MockResponse>>>,
    pub calls: Arc<Mutex<Vec<Vec<String>>>>,
}

impl MockCommandRunner {
    pub fn new(responses: Vec<MockResponse>) -> Self {
        Self {
            responses: Arc::new(Mutex::new(responses)),
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn make_output(resp: &MockResponse) -> Output {
        use std::os::unix::process::ExitStatusExt;
        Output {
            status: std::process::ExitStatus::from_raw(resp.exit_code << 8),
            stdout: resp.stdout.as_bytes().to_vec(),
            stderr: resp.stderr.as_bytes().to_vec(),
        }
    }
}

impl CommandRunner for MockCommandRunner {
    fn run(&self, cmd: &mut Command) -> Result<Output, std::io::Error> {
        let args: Vec<String> = std::iter::once(cmd.get_program().to_string_lossy().into_owned())
            .chain(cmd.get_args().map(|a| a.to_string_lossy().into_owned()))
            .collect();
        self.calls.lock().unwrap().push(args);

        let mut responses = self.responses.lock().unwrap();
        if responses.is_empty() {
            use std::os::unix::process::ExitStatusExt;
            return Ok(Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: Vec::new(),
                stderr: Vec::new(),
            });
        }
        let resp = responses.remove(0);
        Ok(Self::make_output(&resp))
    }

    fn run_with_stdin(
        &self,
        cmd: &mut Command,
        _stdin_data: &str,
    ) -> Result<Output, std::io::Error> {
        self.run(cmd)
    }
}

/// Create an SshClient with a MockCommandRunner and return both.
/// Returns (client, calls_handle) where calls_handle lets you inspect what commands were run.
pub fn mock_ssh_client(responses: Vec<MockResponse>) -> (SshClient, Arc<Mutex<Vec<Vec<String>>>>) {
    let mock = MockCommandRunner::new(responses);
    let calls = mock.calls.clone();
    let client = SshClient::with_runner("test-host", "deploy", 22, None, true, Box::new(mock));
    (client, calls)
}
