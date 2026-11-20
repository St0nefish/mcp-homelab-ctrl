//! Whether a value is shaped like a credential: one definition, shared by the
//! controller's redaction heuristics (`hlctrl_core::files::secrets`,
//! `files::redact::classify`) and the helper's secret scrub, whose
//! `file.read` view keeps a short value only when it looks random
//! (`exec::scrub`).
//!
//! A **pure** module: it reads a `&str` and answers a `bool`.

/// Shortest value considered for the entropy rule. Below this, high entropy is
/// indistinguishable from a short opaque identifier.
pub const MIN_ENTROPY_LEN: usize = 20;

/// Shannon entropy, in bits per character, above which a value of at least
/// [`MIN_ENTROPY_LEN`] characters is treated as secret-shaped. Base64 and hex
/// credentials sit well above it; words, paths, URLs and version strings sit
/// below.
pub const ENTROPY_BITS_PER_CHAR: f64 = 3.5;

/// Whether a value's shape says it is a credential rather than configuration.
///
/// Values that are plainly structural — a URL, a path, something containing
/// whitespace, a number, a boolean — are excluded before entropy is measured,
/// because a long URL can clear the entropy bar on its own. The value's
/// surrounding whitespace is not part of its shape: this judges a value, not a
/// stream.
pub fn value_looks_random(value: &str) -> bool {
    let v = value.trim();

    if v.len() < MIN_ENTROPY_LEN
        || v.contains(char::is_whitespace)
        || v.contains("://")
        || v.starts_with('/')
        || v.starts_with('.')
        || v.eq_ignore_ascii_case("true")
        || v.eq_ignore_ascii_case("false")
        || v.chars().all(|c| c.is_ascii_digit() || c == '.')
    {
        return false;
    }

    shannon_bits_per_char(v) >= ENTROPY_BITS_PER_CHAR
}

/// Shannon entropy of `value` in bits per character.
pub fn shannon_bits_per_char(value: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut total = 0usize;
    for c in value.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let total = total as f64;
    -counts
        .values()
        .map(|&n| {
            let p = n as f64 / total;
            p * p.log2()
        })
        .sum::<f64>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_look_random_and_configuration_does_not() {
        assert!(value_looks_random("Zx9pQ2rT7vLm4Ks8Wn3Yb6Hd"));
        for v in [
            "postgres",
            "hunter22",
            "https://example.org/a/very/long/path/indeed",
            "/var/lib/something/long/enough",
            "1.2.3.4.5.6.7.8.9.10.11",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "two words that are long enough",
        ] {
            assert!(!value_looks_random(v), "{v}");
        }
    }
}
