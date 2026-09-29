//! Transforms applied to a fetched secret before it is stored.
//!
//! Some consumers want a derivative of the secret rather than the secret: an
//! Authelia OIDC client stores the *hash* of its client secret, while the
//! relying party holds the plaintext. A transform turns the one value the
//! resolver fetched into what is written, so the operator keeps a single
//! 1Password item and the plaintext still never leaves a [`SecretValue`].

use argon2::password_hash::PasswordHasher;
use argon2::{Algorithm, Argon2, Params, Version};

use super::SecretValue;
use crate::error::{HlError, Result};

/// Argon2id memory cost, KiB (64 MiB).
const ARGON2_M_COST: u32 = 65536;
/// Argon2id iterations.
const ARGON2_T_COST: u32 = 3;
/// Argon2id lanes.
const ARGON2_P_COST: u32 = 4;
/// Argon2id output length, bytes.
const ARGON2_OUTPUT_LEN: usize = 32;

/// What to store in place of the fetched value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SecretTransform {
    /// The value itself.
    #[default]
    None,
    /// An Argon2id PHC string (`$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>`)
    /// with a fresh 16-byte random salt — the form Authelia accepts for a
    /// client secret or a password digest.
    Argon2id,
}

impl SecretTransform {
    /// Apply this transform, consuming `value` (which zeroizes on drop).
    ///
    /// # Errors
    ///
    /// [`HlError::SecretBackendFailed`] when hashing fails. The message names
    /// the transform, never the value.
    pub fn apply(self, value: SecretValue) -> Result<SecretValue> {
        match self {
            SecretTransform::None => Ok(value),
            SecretTransform::Argon2id => argon2id(&value),
        }
    }
}

fn argon2id(value: &SecretValue) -> Result<SecretValue> {
    let failed = || HlError::SecretBackendFailed {
        message: "argon2id hashing of the secret failed".to_string(),
    };
    let params = Params::new(
        ARGON2_M_COST,
        ARGON2_T_COST,
        ARGON2_P_COST,
        Some(ARGON2_OUTPUT_LEN),
    )
    .map_err(|_| failed())?;
    let hasher = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    // `hash_password` draws a 16-byte salt from the OS RNG.
    let hash = hasher
        .hash_password(value.expose().as_bytes())
        .map_err(|_| failed())?;
    Ok(SecretValue::new(hash.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::PasswordVerifier;
    use argon2::password_hash::phc::PasswordHash;

    #[test]
    fn none_passes_the_value_through() {
        let v = SecretTransform::None
            .apply(SecretValue::new("plain".into()))
            .unwrap();
        assert_eq!(v.expose(), "plain");
    }

    #[test]
    fn argon2id_yields_a_verifiable_phc_string_with_the_pinned_parameters() {
        let v = SecretTransform::Argon2id
            .apply(SecretValue::new("CANARY-pw".into()))
            .unwrap();
        let phc = v.expose();
        assert!(
            phc.starts_with("$argon2id$v=19$m=65536,t=3,p=4$"),
            "unexpected PHC prefix: {phc}"
        );
        assert!(!phc.contains("CANARY"));
        let parsed = PasswordHash::new(phc).expect("PHC string parses");
        // 16-byte salt → 22 base64 chars; 32-byte hash → 43.
        let fields: Vec<&str> = phc.split('$').collect();
        assert_eq!(fields.len(), 6, "{phc}");
        assert_eq!(fields[4].len(), 22, "salt length: {phc}");
        assert_eq!(fields[5].len(), 43, "hash length: {phc}");
        Argon2::default()
            .verify_password(b"CANARY-pw", &parsed)
            .expect("hash verifies against the original value");
        assert!(
            Argon2::default()
                .verify_password(b"wrong", &parsed)
                .is_err()
        );
    }

    #[test]
    fn argon2id_salts_each_hash() {
        let a = SecretTransform::Argon2id
            .apply(SecretValue::new("same".into()))
            .unwrap();
        let b = SecretTransform::Argon2id
            .apply(SecretValue::new("same".into()))
            .unwrap();
        assert_ne!(a.expose(), b.expose());
    }
}
