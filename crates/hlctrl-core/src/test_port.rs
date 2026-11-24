//! A loopback address that refuses every connection, for tests.
//!
//! Binding a port and dropping the socket hands back an address nothing
//! listens on, until a parallel test's server binds port 0 and the kernel
//! hands it the same port: the "refused" request is then answered by another
//! test's fake. [`RefusedPort`] closes that race. It keeps a socket bound to
//! the port, never listening on it, for as long as the value lives: a
//! connect is refused (there is no listener), and no other socket can take
//! the port (it is in use).

use std::net::SocketAddr;

use tokio::net::TcpSocket;

/// A loopback TCP port that is held and refuses connections until dropped.
///
/// Bind the value to a name that lives as long as the request: a temporary
/// (`client(&refused_base(), ..)`) is dropped at the end of its statement,
/// which releases the port before the request is sent.
#[derive(Debug)]
pub struct RefusedPort {
    addr: SocketAddr,
    _held: TcpSocket,
}

impl RefusedPort {
    /// Hold a free loopback port without listening on it.
    ///
    /// # Panics
    ///
    /// Panics if the socket cannot be created or bound; this is test support.
    #[must_use]
    pub fn hold() -> Self {
        let socket = TcpSocket::new_v4().expect("create socket");
        socket
            .bind("127.0.0.1:0".parse().expect("loopback address"))
            .expect("bind ephemeral port");
        let addr = socket.local_addr().expect("local addr");
        Self {
            addr,
            _held: socket,
        }
    }

    /// The `http://127.0.0.1:<port>` base URL of the held port.
    #[must_use]
    pub fn base(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The held address.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    #[tokio::test]
    async fn a_held_port_refuses_connections() {
        let refused = RefusedPort::hold();
        let err = tokio::net::TcpStream::connect(refused.addr())
            .await
            .expect_err("nothing listens");
        assert_eq!(err.kind(), ErrorKind::ConnectionRefused, "{err:?}");
        assert_eq!(refused.base(), format!("http://{}", refused.addr()));
    }

    #[tokio::test]
    async fn a_held_port_cannot_be_taken_by_another_socket() {
        let refused = RefusedPort::hold();
        let taken = tokio::net::TcpListener::bind(refused.addr()).await;
        assert!(taken.is_err(), "the held port was handed out again");
    }

    #[tokio::test]
    async fn parallel_binds_never_land_on_a_held_port() {
        let refused = RefusedPort::hold();
        let mut listeners = Vec::new();
        for _ in 0..200 {
            listeners.push(
                tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind"),
            );
        }
        assert!(
            listeners
                .iter()
                .all(|l| l.local_addr().expect("addr") != refused.addr()),
            "a listener was given the held port"
        );
    }
}
