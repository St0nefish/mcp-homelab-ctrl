//! The freshness token of a redacted file.
//!
//! An ordinary file's read returns the SHA-256 of its content, and an edit
//! must present it back. For a redacted file that hash is a guessing oracle:
//! with the masked text in hand, an agent can hash candidate secrets until
//! one matches. A redacted file's read therefore returns an HMAC-SHA256 of
//! the real content under a key drawn at random once per process — as good
//! as the hash for detecting a change, useless for testing a guess, since
//! the key never leaves the process.
//!
//! The token is bound to the file as well as its content: the MAC covers the
//! file's resolved real path (length-prefixed) and then the content, so a
//! token read from one file is never valid for another that happens to hold
//! the same bytes.
//!
//! A restart draws a new key, so a token read before it no longer matches:
//! the edit fails as a stale read and the file must be read again.

use std::sync::OnceLock;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use crate::error::{HlError, Result};

static KEY: OnceLock<[u8; 32]> = OnceLock::new();

fn key() -> Result<&'static [u8; 32]> {
    if let Some(k) = KEY.get() {
        return Ok(k);
    }
    let mut fresh = [0u8; 32];
    getrandom::fill(&mut fresh).map_err(|e| {
        HlError::Config(format!(
            "cannot draw the redacted-file token key from the OS: {e}"
        ))
    })?;
    // A racing initializer may win; either key is as good, and every later
    // caller sees the one that was stored.
    Ok(KEY.get_or_init(|| fresh))
}

/// Draw the process key now, so a server fails at start rather than on its
/// first redacted read.
///
/// # Errors
///
/// [`HlError::Config`] when the OS random source is unavailable.
pub fn init_token_key() -> Result<()> {
    key().map(|_| ())
}

/// The opaque freshness token of the redacted file at `path` (its resolved
/// real path) holding the real `content`: hex-encoded
/// HMAC-SHA256(key, len(path) ‖ path ‖ content) under the process key, with
/// `len(path)` as 8 big-endian bytes.
///
/// # Errors
///
/// As [`init_token_key`].
pub fn freshness_token(path: &str, content: &str) -> Result<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key()?).expect("HMAC accepts any key length");
    mac.update(&(path.len() as u64).to_be_bytes());
    mac.update(path.as_bytes());
    mac.update(content.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Check that `current_content` of the file at `path` still yields
/// `expected` — the token a prior read of that redacted file handed the
/// caller.
///
/// # Errors
///
/// [`HlError::StaleRead`] carrying the two tokens (never a plain hash) when
/// the content changed or the token was issued by another process.
pub fn ensure_fresh_token(expected: &str, path: &str, current_content: &str) -> Result<()> {
    let actual = freshness_token(path, current_content)?;
    if actual != expected {
        return Err(HlError::StaleRead {
            message: "content has changed since it was last read (or the server restarted, \
                      which invalidates every redacted-file token); read it again"
                .to_string(),
            expected: expected.to_string(),
            actual,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::model::content_hash;

    const P: &str = "/pool1/docker/data/app/config.yml";

    #[test]
    fn token_is_stable_in_process_and_not_the_plain_hash() {
        let a = freshness_token(P, "password: x\n").unwrap();
        assert_eq!(a, freshness_token(P, "password: x\n").unwrap());
        assert_eq!(a.len(), 64);
        assert_ne!(a, content_hash("password: x\n"));
        assert_ne!(a, freshness_token(P, "password: y\n").unwrap());
    }

    #[test]
    fn identical_content_at_two_paths_has_different_tokens() {
        let content = "password: x\n";
        let other = "/pool1/docker/data/other/config.yml";
        let a = freshness_token(P, content).unwrap();
        let b = freshness_token(other, content).unwrap();
        assert_ne!(a, b);
        // The path is length-prefixed: moving bytes between path and content
        // does not collide.
        assert_ne!(
            freshness_token("/a/b", "cd").unwrap(),
            freshness_token("/a/bc", "d").unwrap()
        );
        let err = ensure_fresh_token(&a, other, content).unwrap_err();
        assert!(matches!(err, HlError::StaleRead { .. }), "{err:?}");
        ensure_fresh_token(&a, P, content).expect("same file");
    }

    #[test]
    fn a_stale_token_reports_tokens_only() {
        let content = "password: CANARY\n";
        let err = ensure_fresh_token(&content_hash(content), P, content).unwrap_err();
        let HlError::StaleRead {
            expected, actual, ..
        } = &err
        else {
            panic!("{err:?}");
        };
        assert_eq!(expected, &content_hash(content));
        assert_eq!(actual, &freshness_token(P, content).unwrap());
        ensure_fresh_token(actual, P, content).expect("fresh");
    }
}
