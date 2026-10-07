//! `hlctrl-priv relay` (§3.2): sshd's `ForceCommand` for the `hlctrl` login.
//!
//! It runs as `hlctrl`, connects to the helper's socket, and copies bytes
//! both ways between its stdin/stdout (the SSH session channel) and the
//! socket. It parses nothing and decides nothing: the helper's peer check
//! (§3.4) sees the relay's uid, `hlctrl`, and the protocol is the helper's
//! business.
//!
//! - stdin EOF shuts down the socket's write side, so the helper sees the
//!   client's half-close (the end of a call or a session).
//! - Socket EOF ends the relay once stdout is flushed. The helper may answer
//!   and close before reading anything (a peer refusal); that answer still
//!   reaches stdout.
//! - A connect failure writes nothing to stdout; the binary reports it on
//!   stderr and exits with [`RELAY_EXIT_UNAVAILABLE`](crate::proto::RELAY_EXIT_UNAVAILABLE).

use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;

/// Why a relay ended other than by the helper closing the socket.
#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    /// The helper's socket could not be connected to.
    #[error("cannot connect to {path}: {source}")]
    Connect {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// Copying between the channel and the socket failed.
    #[error("relay: {0}")]
    Io(#[from] std::io::Error),
}

/// Connect to `socket` and relay between `input`/`output` and it until the
/// socket reaches EOF.
///
/// `input` is read on a thread of its own: when it ends (EOF or an error)
/// the socket's write side is shut down. The calling thread copies the
/// socket to `output`, which is flushed before this returns. The input
/// thread is not joined, so a process that returns from here exits even
/// while its stdin is still open.
///
/// # Errors
///
/// [`RelayError::Connect`] before anything is written to `output`;
/// [`RelayError::Io`] when the socket or `output` fails mid-relay.
pub fn run<I, O>(socket: &Path, input: I, output: &mut O) -> Result<(), RelayError>
where
    I: Read + Send + 'static,
    O: Write,
{
    let sock = UnixStream::connect(socket).map_err(|source| RelayError::Connect {
        path: socket.display().to_string(),
        source,
    })?;
    let to_helper = sock.try_clone()?;
    std::thread::spawn(move || {
        let mut input = input;
        let mut to_helper = to_helper;
        // A write the helper refused (it answered and closed) ends the input
        // side the same way EOF does; the helper's answer is still read.
        let _ = pump(&mut input, &mut to_helper);
        let _ = to_helper.shutdown(Shutdown::Write);
    });
    let mut from_helper = sock;
    pump(&mut from_helper, output)?;
    output.flush()?;
    Ok(())
}

/// Copy `from` to `to` until EOF, passing on each read as soon as it
/// arrives. Not `std::io::copy`: between a socket and a pipe it splices,
/// and a blocking splice from a socket can sit on bytes already received
/// while it waits for more, which stalls a session's answer.
fn pump(from: &mut impl Read, to: &mut impl Write) -> std::io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        to.write_all(&buf[..n])?;
        to.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::os::unix::net::UnixListener;

    fn listener() -> (tempfile::TempDir, std::path::PathBuf, UnixListener) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("helper.sock");
        let l = UnixListener::bind(&path).unwrap();
        (dir, path, l)
    }

    /// A pipe whose write end the test holds, for the relay's input.
    fn pipe() -> (std::io::PipeReader, std::io::PipeWriter) {
        std::io::pipe().unwrap()
    }

    #[test]
    fn bytes_go_both_ways_and_input_eof_half_closes() {
        let (_dir, path, l) = listener();
        let server = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut r = std::io::BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            assert_eq!(line, "request\n");
            // The relay passes on the client's half-close.
            let mut rest = Vec::new();
            r.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, b"more");
            let mut w = s;
            w.write_all(b"response\n").unwrap();
        });
        let (input, mut feed) = pipe();
        feed.write_all(b"request\nmore").unwrap();
        drop(feed);
        let mut out = Vec::new();
        run(&path, input, &mut out).unwrap();
        server.join().unwrap();
        assert_eq!(out, b"response\n");
    }

    #[test]
    fn an_answer_before_any_read_reaches_the_output() {
        // The peer refusal (§3.4): the helper writes and closes without
        // reading, while the client's input is still open.
        let (_dir, path, l) = listener();
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.write_all(b"refused\n").unwrap();
        });
        let (input, _feed) = pipe();
        let mut out = Vec::new();
        run(&path, input, &mut out).unwrap();
        server.join().unwrap();
        assert_eq!(out, b"refused\n");
    }

    /// A session (§4.2): the helper answers and keeps the connection open,
    /// the client keeps its input open. The answer reaches the output while
    /// both stay open, through real pipes on both sides, as under sshd.
    #[test]
    fn a_session_answer_arrives_while_both_sides_stay_open() {
        let (_dir, path, l) = listener();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut r = std::io::BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let mut w = s;
            w.write_all(b"held\n").unwrap();
            release_rx.recv().unwrap();
            // The client's half-close ends the session.
            let mut rest = Vec::new();
            r.read_to_end(&mut rest).unwrap();
        });
        let (input, mut feed) = pipe();
        let (mut out_r, out_w) = pipe();
        let relay = std::thread::spawn(move || {
            let mut out_w = out_w;
            run(&path, input, &mut out_w)
        });
        feed.write_all(b"lock.session\n").unwrap();
        let mut got = [0u8; 5];
        out_r.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"held\n");
        release_tx.send(()).unwrap();
        drop(feed);
        relay.join().unwrap().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn a_missing_socket_is_a_connect_error_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("absent.sock");
        let (input, _feed) = pipe();
        let mut out = Vec::new();
        let e = run(&path, input, &mut out).unwrap_err();
        assert!(
            matches!(&e, RelayError::Connect { source, .. }
                if source.kind() == std::io::ErrorKind::NotFound),
            "{e:?}"
        );
        assert!(out.is_empty());
    }
}
