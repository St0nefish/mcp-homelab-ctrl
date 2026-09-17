//! Tracks the single active resolver connection.
//!
//! Design (`docs/file-management-design.md` §6.2): **"One active resolver.
//! A new tunnel evicts the previous one. The system has a single operator who
//! uses one machine at a time."** This registry is the process-wide source of
//! truth for which resolver socket is current, and issues the unguessable
//! per-connect tokens that appear in `resolver_not_connected` and become part
//! of the forwarded socket's filename
//! (`/run/hlctrl/resolvers/<token>.sock`).
//!
//! This module does not itself watch the filesystem or accept connections —
//! that lives with whatever wires the resolver tunnel's SSH server up
//! (outside this crate). It answers two questions for that caller: "is a
//! resolver connected right now" ([`ResolverRegistry::current`]) and "make
//! this token the active one" ([`ResolverRegistry::adopt`]).

use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::HlError;

/// How long an issued token is retained in this registry's own bookkeeping
/// before being pruned as stale.
///
/// This does **not** gate [`ResolverRegistry::adopt`] — adopting trusts the
/// caller's own liveness signal (it only calls `adopt` after observing a
/// live forwarded socket for that token), which is a stronger guarantee than
/// this process remembering that it once handed the token out. The TTL exists
/// only so `issued` bookkeeping does not grow without bound across a
/// long-running process, and so a token that leaks into a log line stops
/// being meaningful to this registry after the window closes.
pub const TOKEN_TTL: Duration = Duration::from_secs(5 * 60);

/// The resolver socket that is current for this process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveResolver {
    pub token: String,
    pub socket: PathBuf,
}

struct State {
    /// Token of the currently adopted resolver, if any.
    active: Option<String>,
    /// Tokens issued via `issue_token`, with issuance time, pruned lazily by
    /// [`TOKEN_TTL`] on the next `issue_token`/`adopt` call.
    issued: HashMap<String, Instant>,
}

/// Tracks the single active resolver connection for this process.
///
/// **Single active resolver by design.** The homelab has one operator using
/// one machine at a time, so [`adopt`](ResolverRegistry::adopt)
/// unconditionally replaces whatever token was previously active rather than
/// tracking a set — there is no queueing or multi-tenant story here. A second
/// operator (or the same operator reconnecting from a new tunnel) simply
/// takes over.
pub struct ResolverRegistry {
    socket_dir: PathBuf,
    host: String,
    state: Mutex<State>,
}

impl ResolverRegistry {
    /// `socket_dir` is where forwarded resolver sockets land (the
    /// `/run/hlctrl/resolvers` bind mount in `docs/file-management-design.md`
    /// §6.2); `host` is the value reported back in `resolver_not_connected`
    /// so the connect skill knows which host to `ssh -R` into.
    pub fn new(socket_dir: PathBuf, host: String) -> Self {
        Self {
            socket_dir,
            host,
            state: Mutex::new(State {
                active: None,
                issued: HashMap::new(),
            }),
        }
    }

    /// Issue a fresh, unguessable token for a new resolver connection.
    ///
    /// Tokens are 128 bits read from `/dev/urandom`, hex-encoded — enough
    /// entropy that a token cannot be feasibly guessed, since it stands in
    /// for authorization: the socket path it becomes
    /// (`socket_for(token)`) is trusted by [`current`](Self::current) purely
    /// on the strength of the token being unguessable and the socket having
    /// been bind-mounted only for a connection the operator actually opened.
    pub fn issue_token(&self) -> Result<String, HlError> {
        let token = random_token()?;
        let mut state = self.state.lock().expect("resolver registry mutex poisoned");
        prune_expired(&mut state.issued);
        state.issued.insert(token.clone(), Instant::now());
        Ok(token)
    }

    /// The socket path a given token corresponds to under this registry's
    /// `socket_dir`.
    pub fn socket_for(&self, token: &str) -> PathBuf {
        self.socket_dir.join(format!("{token}.sock"))
    }

    /// The single active resolver, if its socket exists.
    ///
    /// "Connected" here means only that the socket **file exists** at
    /// `socket_for(active_token)` — a cheap filesystem check, not a dial. A
    /// stale socket (the tunnel died but the file wasn't cleaned up) still
    /// passes this check; it is [`crate::resolver::client::fetch`]'s job to
    /// turn a failed *dial* against a stale socket into
    /// [`HlError::ResolverUnreachable`] rather than a hang. Splitting the
    /// checks this way keeps `current()` fast and non-blocking for callers
    /// that just want to decide whether to attempt a fetch at all.
    pub async fn current(&self) -> Option<ActiveResolver> {
        let token = {
            let state = self.state.lock().expect("resolver registry mutex poisoned");
            state.active.clone()?
        };
        let socket = self.socket_for(&token);
        if tokio::fs::metadata(&socket).await.is_ok() {
            Some(ActiveResolver { token, socket })
        } else {
            None
        }
    }

    /// Make `token` the active resolver, evicting whatever was previously
    /// active. See the module and struct docs: a new connection always wins.
    pub async fn adopt(&self, token: &str) {
        let mut state = self.state.lock().expect("resolver registry mutex poisoned");
        prune_expired(&mut state.issued);
        state.issued.remove(token);
        state.active = Some(token.to_string());
    }

    /// Clear the active resolver. After this, [`current`](Self::current)
    /// returns `None` until the next [`adopt`](Self::adopt).
    pub async fn evict(&self) {
        let mut state = self.state.lock().expect("resolver registry mutex poisoned");
        state.active = None;
    }

    /// Build a fresh [`HlError::ResolverNotConnected`], with a newly issued
    /// token and this registry's configured host.
    pub fn not_connected(&self) -> HlError {
        // A token that cannot be made unguessable is worse than no token: it
        // would be handed out as if it authorized a socket. Surface the
        // failure instead — the caller sees why, and no weak token exists.
        match self.issue_token() {
            Ok(token) => HlError::ResolverNotConnected {
                message: format!(
                    "no resolver is connected; open one with the connect skill \
                     (token valid for {}s)",
                    TOKEN_TTL.as_secs()
                ),
                token,
                host: self.host.clone(),
            },
            Err(e) => e,
        }
    }
}

fn prune_expired(issued: &mut HashMap<String, Instant>) {
    issued.retain(|_, issued_at| issued_at.elapsed() < TOKEN_TTL);
}

/// 128 bits of randomness, hex-encoded.
///
/// Reads directly from `/dev/urandom` rather than pulling in a `rand`
/// dependency — this crate is unix-socket-only already (see
/// `secrets-agent`'s own platform story), so `/dev/urandom` is always
/// present in practice.
///
/// An unreadable `/dev/urandom` is an **error**, not a fallback. The token is
/// what stands in for authorization on a resolver socket, so a degraded
/// source would quietly collapse it from 128 unguessable bits to a small,
/// time-correlated space that an attacker on the MCP host could enumerate.
/// Failing to issue a token costs one clear error; issuing a guessable one
/// costs the property the token exists for.
fn random_token() -> Result<String, HlError> {
    let mut buf = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| {
            HlError::Config(format!(
                "cannot read /dev/urandom for a resolver token: {e}"
            ))
        })?;
    Ok(hex::encode(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_token_is_unique() {
        let reg = ResolverRegistry::new(PathBuf::from("/run/hlctrl/resolvers"), "alpha".into());
        let a = reg.issue_token().expect("token");
        let b = reg.issue_token().expect("token");
        assert_ne!(a, b);
        assert!(!a.is_empty());
    }

    #[tokio::test]
    async fn current_is_none_before_any_adopt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = ResolverRegistry::new(dir.path().to_path_buf(), "alpha".into());
        assert!(reg.current().await.is_none());
    }

    #[tokio::test]
    async fn current_is_none_when_no_socket_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = ResolverRegistry::new(dir.path().to_path_buf(), "alpha".into());
        let token = reg.issue_token().expect("token");
        reg.adopt(&token).await; // adopted, but no socket file was ever created
        assert!(reg.current().await.is_none());
    }

    #[tokio::test]
    async fn current_returns_active_resolver_when_socket_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = ResolverRegistry::new(dir.path().to_path_buf(), "alpha".into());
        let token = reg.issue_token().expect("token");
        std::fs::File::create(reg.socket_for(&token)).expect("create fake socket file");

        reg.adopt(&token).await;
        let active = reg.current().await.expect("should be current");
        assert_eq!(active.token, token);
        assert_eq!(active.socket, reg.socket_for(&token));
    }

    #[tokio::test]
    async fn adopt_evicts_previous() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = ResolverRegistry::new(dir.path().to_path_buf(), "alpha".into());
        let t1 = reg.issue_token().expect("token");
        let t2 = reg.issue_token().expect("token");
        std::fs::File::create(reg.socket_for(&t1)).expect("create t1 socket file");
        std::fs::File::create(reg.socket_for(&t2)).expect("create t2 socket file");

        reg.adopt(&t1).await;
        assert_eq!(reg.current().await.expect("t1 current").token, t1);

        reg.adopt(&t2).await;
        let current = reg.current().await.expect("t2 current");
        assert_eq!(
            current.token, t2,
            "adopt must evict the previously active resolver"
        );
    }

    #[tokio::test]
    async fn evict_clears_the_active_resolver() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg = ResolverRegistry::new(dir.path().to_path_buf(), "alpha".into());
        let token = reg.issue_token().expect("token");
        std::fs::File::create(reg.socket_for(&token)).expect("create fake socket file");
        reg.adopt(&token).await;
        assert!(reg.current().await.is_some());

        reg.evict().await;
        assert!(reg.current().await.is_none());
    }

    #[test]
    fn not_connected_carries_token_and_host() {
        let reg = ResolverRegistry::new(PathBuf::from("/run/hlctrl/resolvers"), "alpha".into());
        let err = reg.not_connected();
        match err {
            HlError::ResolverNotConnected {
                token,
                host,
                message,
            } => {
                assert!(!token.is_empty());
                assert_eq!(host, "alpha");
                assert!(!message.is_empty());
            }
            other => panic!("expected ResolverNotConnected, got: {other:?}"),
        }
    }

    #[test]
    fn not_connected_issues_a_fresh_token_each_time() {
        let reg = ResolverRegistry::new(PathBuf::from("/run/hlctrl/resolvers"), "alpha".into());
        let HlError::ResolverNotConnected { token: t1, .. } = reg.not_connected() else {
            panic!("expected ResolverNotConnected");
        };
        let HlError::ResolverNotConnected { token: t2, .. } = reg.not_connected() else {
            panic!("expected ResolverNotConnected");
        };
        assert_ne!(t1, t2);
    }
}
