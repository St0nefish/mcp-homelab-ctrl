//! A YAML number: an unsigned or negative 64-bit integer, or a float.

use std::fmt;
use std::hash::{Hash, Hasher};

/// A number read from, or to be written to, YAML.
///
/// Integers are held exactly: a non-negative one as a `u64`, a negative one as
/// an `i64`. Everything else is an `f64`, including `.inf`, `-.inf` and
/// `.nan`. The representation is private so that a non-negative integer is
/// never held as the negative kind: `Number::from(5i64)` and
/// `Number::from(5u64)` are the same number.
///
/// Equality and hashing follow YAML rather than IEEE: there is one NaN, equal
/// to itself, and `0.0` and `-0.0` are equal. An integer never equals a float
/// (`1` and `1.0` are different keys).
#[derive(Clone, Copy)]
pub struct Number {
    n: N,
}

#[derive(Clone, Copy, Debug)]
enum N {
    PosInt(u64),
    /// Always below zero.
    NegInt(i64),
    Float(f64),
}

impl Number {
    /// Whether the number is an integer that fits an `i64`.
    pub fn is_i64(&self) -> bool {
        self.as_i64().is_some()
    }

    /// Whether the number is a non-negative integer (it fits a `u64`).
    pub fn is_u64(&self) -> bool {
        matches!(self.n, N::PosInt(_))
    }

    /// Whether the number is a float.
    pub fn is_f64(&self) -> bool {
        matches!(self.n, N::Float(_))
    }

    /// The number as an `i64`, when it is an integer in that range.
    pub fn as_i64(&self) -> Option<i64> {
        match self.n {
            N::PosInt(u) => i64::try_from(u).ok(),
            N::NegInt(i) => Some(i),
            N::Float(_) => None,
        }
    }

    /// The number as a `u64`, when it is a non-negative integer.
    pub fn as_u64(&self) -> Option<u64> {
        match self.n {
            N::PosInt(u) => Some(u),
            N::NegInt(_) | N::Float(_) => None,
        }
    }

    /// The number as an `f64`. An integer is converted (and may round).
    pub fn as_f64(&self) -> Option<f64> {
        Some(match self.n {
            N::PosInt(u) => u as f64,
            N::NegInt(i) => i as f64,
            N::Float(f) => f,
        })
    }

    /// Whether the number is `.nan`.
    pub fn is_nan(&self) -> bool {
        matches!(self.n, N::Float(f) if f.is_nan())
    }

    /// Whether the number is `.inf` or `-.inf`.
    pub fn is_infinite(&self) -> bool {
        matches!(self.n, N::Float(f) if f.is_infinite())
    }

    /// Whether the number is an integer or a finite float.
    pub fn is_finite(&self) -> bool {
        match self.n {
            N::Float(f) => f.is_finite(),
            N::PosInt(_) | N::NegInt(_) => true,
        }
    }

    /// Hand the number to a serde visitor, as the kind it is.
    pub(crate) fn visit<'de, V, E>(self, visitor: V) -> Result<V::Value, E>
    where
        V: serde::de::Visitor<'de>,
        E: serde::de::Error,
    {
        match self.n {
            N::PosInt(u) => visitor.visit_u64(u),
            N::NegInt(i) => visitor.visit_i64(i),
            N::Float(f) => visitor.visit_f64(f),
        }
    }

    /// The number as serde's description of an unexpected value.
    pub(crate) fn unexpected(&self) -> serde::de::Unexpected<'static> {
        match self.n {
            N::PosInt(u) => serde::de::Unexpected::Unsigned(u),
            N::NegInt(i) => serde::de::Unexpected::Signed(i),
            N::Float(f) => serde::de::Unexpected::Float(f),
        }
    }

    pub(crate) fn serialize_into<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.n {
            N::PosInt(u) => s.serialize_u64(u),
            N::NegInt(i) => s.serialize_i64(i),
            N::Float(f) => s.serialize_f64(f),
        }
    }
}

impl PartialEq for Number {
    fn eq(&self, other: &Self) -> bool {
        match (self.n, other.n) {
            (N::PosInt(a), N::PosInt(b)) => a == b,
            (N::NegInt(a), N::NegInt(b)) => a == b,
            // YAML has one NaN, and `0.0 == -0.0` already holds.
            (N::Float(a), N::Float(b)) => (a.is_nan() && b.is_nan()) || a == b,
            _ => false,
        }
    }
}

impl Eq for Number {}

impl Hash for Number {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self.n {
            N::PosInt(u) => {
                0u8.hash(state);
                u.hash(state);
            }
            N::NegInt(i) => {
                1u8.hash(state);
                i.hash(state);
            }
            N::Float(f) => {
                2u8.hash(state);
                // Equal numbers hash alike: one NaN, and -0.0 as 0.0.
                let canonical = if f.is_nan() {
                    f64::NAN.to_bits()
                } else if f == 0.0 {
                    0.0f64.to_bits()
                } else {
                    f.to_bits()
                };
                canonical.hash(state);
            }
        }
    }
}

impl fmt::Debug for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Number({self})")
    }
}

/// The number as YAML spells it: an integer in decimal, a float in its
/// shortest round-trip form with at least one fractional digit (`1.0`,
/// `1000.0`, `0.00001`), in exponent form beyond that (`1e16`, `1.5e-7`), and
/// `.inf`, `-.inf`, `.nan`.
impl fmt::Display for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.n {
            N::PosInt(u) => write!(f, "{u}"),
            N::NegInt(i) => write!(f, "{i}"),
            N::Float(x) if x.is_nan() => f.write_str(".nan"),
            N::Float(x) if x.is_infinite() => f.write_str(if x.is_sign_negative() {
                "-.inf"
            } else {
                ".inf"
            }),
            N::Float(x) => f.write_str(&format_finite(x)),
        }
    }
}

/// A finite float laid out the way the `ryu` crate's `format_finite` does
/// (plain notation for a decimal exponent in `-5..16`, otherwise scientific),
/// from the shortest round-trip digits Rust's own formatter gives.
fn format_finite(x: f64) -> String {
    // `{:e}` is the shortest round-trip form, e.g. `1.5e-7`, `1e16`, `0e0`.
    let sci = format!("{x:e}");
    let (sign, sci) = match sci.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", sci.as_str()),
    };
    let (mantissa, exp) = sci.split_once('e').unwrap_or((sci, "0"));
    let exp: i64 = exp.parse().unwrap_or(0);
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let len = digits.len() as i64;
    // The value is 0.<digits> x 10^kk.
    let kk = exp + 1;
    let k = kk - len;
    let mut out = String::from(sign);
    if (0..=16).contains(&kk) && k >= 0 {
        out.push_str(&digits);
        out.extend(std::iter::repeat_n('0', k as usize));
        out.push_str(".0");
    } else if 0 < kk && kk <= 16 {
        let (int, frac) = digits.split_at(kk as usize);
        out.push_str(int);
        out.push('.');
        out.push_str(frac);
    } else if -5 < kk && kk <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', (-kk) as usize));
        out.push_str(&digits);
    } else {
        let (first, rest) = digits.split_at(1);
        out.push_str(first);
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        out.push('e');
        out.push_str(&(kk - 1).to_string());
    }
    out
}

macro_rules! from_signed {
    ($($t:ty)*) => {$(
        impl From<$t> for Number {
            fn from(i: $t) -> Self {
                let i = i as i64;
                if i < 0 {
                    Number { n: N::NegInt(i) }
                } else {
                    Number { n: N::PosInt(i as u64) }
                }
            }
        }
    )*};
}

macro_rules! from_unsigned {
    ($($t:ty)*) => {$(
        impl From<$t> for Number {
            fn from(u: $t) -> Self {
                Number { n: N::PosInt(u as u64) }
            }
        }
    )*};
}

from_signed!(i8 i16 i32 i64 isize);
from_unsigned!(u8 u16 u32 u64 usize);

impl From<f32> for Number {
    fn from(f: f32) -> Self {
        Number::from(f64::from(f))
    }
}

impl From<f64> for Number {
    fn from(f: f64) -> Self {
        // YAML has one NaN: drop its sign and payload.
        let f = if f.is_nan() { f64::NAN } else { f };
        Number { n: N::Float(f) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::hash_map::DefaultHasher;

    fn hash(n: &Number) -> u64 {
        let mut h = DefaultHasher::new();
        n.hash(&mut h);
        h.finish()
    }

    #[test]
    fn display_matches_the_yaml_spelling() {
        for (n, s) in [
            (Number::from(0u64), "0"),
            (Number::from(-7i64), "-7"),
            (Number::from(u64::MAX), "18446744073709551615"),
            (Number::from(i64::MIN), "-9223372036854775808"),
            (Number::from(1.0), "1.0"),
            (Number::from(-1.0), "-1.0"),
            (Number::from(0.0), "0.0"),
            (Number::from(-0.0), "-0.0"),
            (Number::from(1.5), "1.5"),
            (Number::from(1000.0), "1000.0"),
            (Number::from(1e15), "1000000000000000.0"),
            (Number::from(1e16), "1e16"),
            (Number::from(1.5e300), "1.5e300"),
            (Number::from(0.1), "0.1"),
            (Number::from(1e-5), "0.00001"),
            (Number::from(1.25e-5), "0.0000125"),
            (Number::from(1e-6), "1e-6"),
            (Number::from(1.5e-7), "1.5e-7"),
            (Number::from(123456.789), "123456.789"),
            (Number::from(f64::INFINITY), ".inf"),
            (Number::from(f64::NEG_INFINITY), "-.inf"),
            (Number::from(f64::NAN), ".nan"),
        ] {
            assert_eq!(n.to_string(), s);
        }
    }

    #[test]
    fn integers_are_one_kind_whatever_their_source_type() {
        assert_eq!(Number::from(5i64), Number::from(5u8));
        assert!(Number::from(5i64).is_u64());
        assert_eq!(Number::from(-5i32).as_u64(), None);
        assert_eq!(Number::from(-5i32).as_i64(), Some(-5));
        assert_eq!(Number::from(u64::MAX).as_i64(), None);
        assert_eq!(Number::from(3u64).as_f64(), Some(3.0));
        assert_eq!(Number::from(1.5).as_i64(), None);
        assert_ne!(Number::from(1u64), Number::from(1.0));
    }

    #[test]
    fn nan_and_signed_zero_are_equal_and_hash_alike() {
        let nan = Number::from(f64::NAN);
        let other_nan = Number::from(-f64::NAN);
        assert_eq!(nan, other_nan);
        assert_eq!(hash(&nan), hash(&other_nan));
        assert_eq!(Number::from(0.0), Number::from(-0.0));
        assert_eq!(hash(&Number::from(0.0)), hash(&Number::from(-0.0)));
        assert!(nan.is_nan() && !nan.is_finite());
        assert!(Number::from(f64::INFINITY).is_infinite());
    }
}
