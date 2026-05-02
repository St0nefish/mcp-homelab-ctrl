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
    /// Stdin data passed to each `run_with_stdin` call, in order.
    pub stdin_calls: Arc<Mutex<Vec<String>>>,
}

impl MockCommandRunner {
    pub fn new(responses: Vec<MockResponse>) -> Self {
        Self {
            responses: Arc::new(Mutex::new(responses)),
            calls: Arc::new(Mutex::new(Vec::new())),
            stdin_calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Convert a `MockResponse` into a real `std::process::Output`.
    ///
    /// `exit_code` must be in `0..=255`.  On Unix, `ExitStatus::from_raw`
    /// uses the raw waitpid(2) status word, where a normal exit is encoded
    /// as `exit_code << 8`.  Negative values or values > 255 produce
    /// confusing results because the high bit or the low byte would collide
    /// with the signal-number bits of the status word.
    fn make_output(resp: &MockResponse) -> Output {
        debug_assert!(
            (0..=255).contains(&resp.exit_code),
            "MockResponse exit_code must be 0..=255, got {}",
            resp.exit_code
        );
        use std::os::unix::process::ExitStatusExt;
        Output {
            status: std::process::ExitStatus::from_raw(resp.exit_code << 8),
            stdout: resp.stdout.as_bytes().to_vec(),
            stderr: resp.stderr.as_bytes().to_vec(),
        }
    }

    /// Consume the next pre-loaded response or panic if none remain.
    ///
    /// Panicking is intentional: if a test loads N responses and the code
    /// under test makes N+1 calls the test would previously succeed silently
    /// (returning exit_code=0 with empty output).  A panic surfaces the
    /// mismatch immediately.
    fn next_response(&self, args: &[String]) -> MockResponse {
        let mut responses = self.responses.lock().unwrap();
        if responses.is_empty() {
            panic!(
                "MockCommandRunner: no responses remaining for command: {:?}",
                args
            );
        }
        responses.remove(0)
    }
}

impl CommandRunner for MockCommandRunner {
    fn run(&self, cmd: &mut Command) -> Result<Output, std::io::Error> {
        let args: Vec<String> = std::iter::once(cmd.get_program().to_string_lossy().into_owned())
            .chain(cmd.get_args().map(|a| a.to_string_lossy().into_owned()))
            .collect();
        self.calls.lock().unwrap().push(args.clone());
        let resp = self.next_response(&args);
        Ok(Self::make_output(&resp))
    }

    fn run_with_stdin(
        &self,
        cmd: &mut Command,
        stdin_data: &str,
    ) -> Result<Output, std::io::Error> {
        self.stdin_calls.lock().unwrap().push(stdin_data.to_owned());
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

#[cfg(test)]
mod tests {
    use super::*;

    fn make_response(exit_code: i32, stdout: &str) -> MockResponse {
        MockResponse {
            stdout: stdout.to_owned(),
            stderr: String::new(),
            exit_code,
        }
    }

    #[test]
    fn test_responses_consumed_in_order() {
        let mock =
            MockCommandRunner::new(vec![make_response(0, "first"), make_response(1, "second")]);
        let mut cmd = Command::new("echo");

        let out1 = mock.run(&mut cmd).unwrap();
        assert_eq!(out1.stdout, b"first");

        let out2 = mock.run(&mut cmd).unwrap();
        assert_eq!(out2.stdout, b"second");
        assert!(!out2.status.success());
    }

    #[test]
    #[should_panic(expected = "no responses remaining")]
    fn test_panics_on_exhausted_responses() {
        let mock = MockCommandRunner::new(vec![make_response(0, "only one")]);
        let mut cmd = Command::new("echo");

        let _ = mock.run(&mut cmd).unwrap(); // consumes the single response
        let _ = mock.run(&mut cmd).unwrap(); // must panic
    }

    #[test]
    fn test_run_records_call() {
        let mock = MockCommandRunner::new(vec![make_response(0, "ok")]);
        let mut cmd = Command::new("ssh");
        cmd.arg("host");

        let _ = mock.run(&mut cmd).unwrap();

        let calls = mock.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0], vec!["ssh", "host"]);
    }

    #[test]
    fn test_run_with_stdin_records_stdin_data() {
        let mock = MockCommandRunner::new(vec![make_response(0, "ok")]);
        let mut cmd = Command::new("ssh");

        let _ = mock.run_with_stdin(&mut cmd, "file contents\n").unwrap();

        let stdin_calls = mock.stdin_calls.lock().unwrap();
        assert_eq!(stdin_calls.len(), 1);
        assert_eq!(stdin_calls[0], "file contents\n");
    }

    #[test]
    fn test_run_with_stdin_records_call_and_stdin() {
        let mock = MockCommandRunner::new(vec![make_response(0, "out1"), make_response(0, "out2")]);
        let mut cmd = Command::new("scp");
        cmd.arg("remote");

        let _ = mock.run_with_stdin(&mut cmd, "payload1").unwrap();
        let _ = mock.run_with_stdin(&mut cmd, "payload2").unwrap();

        let calls = mock.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);

        let stdin_calls = mock.stdin_calls.lock().unwrap();
        assert_eq!(*stdin_calls, ["payload1", "payload2"]);
    }

    #[test]
    fn test_run_does_not_record_stdin() {
        // run() (no stdin) should not append to stdin_calls
        let mock = MockCommandRunner::new(vec![make_response(0, "ok")]);
        let mut cmd = Command::new("echo");

        let _ = mock.run(&mut cmd).unwrap();

        let stdin_calls = mock.stdin_calls.lock().unwrap();
        assert!(
            stdin_calls.is_empty(),
            "run() must not record stdin: {stdin_calls:?}"
        );
    }

    #[test]
    #[should_panic(expected = "no responses remaining")]
    fn test_panics_on_exhausted_via_run_with_stdin() {
        let mock = MockCommandRunner::new(vec![make_response(0, "only one")]);
        let mut cmd = Command::new("echo");

        let _ = mock.run_with_stdin(&mut cmd, "data1").unwrap();
        let _ = mock.run_with_stdin(&mut cmd, "data2").unwrap(); // must panic
    }
}
