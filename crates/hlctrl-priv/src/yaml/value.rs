//! The YAML document model: [`Value`] and the [`Index`] trait used to look
//! into it.

use std::hash::{Hash, Hasher};

use super::{Mapping, Number};

/// A YAML sequence.
pub type Sequence = Vec<Value>;

/// One YAML node, after aliases are expanded.
///
/// There is no tagged variant: a tag on a node is not kept (see the module
/// docs, "Tags"). Equality and hashing are structural; a [`Mapping`] compares
/// equal to another with the same entries in any order.
#[derive(Clone, Debug, Default)]
pub enum Value {
    /// `null`, `~`, or an empty node.
    #[default]
    Null,
    /// `true` or `false` (also `True`/`TRUE`/`False`/`FALSE`).
    Bool(bool),
    /// An integer or a float.
    Number(Number),
    /// Any other scalar, and every quoted or block scalar.
    String(String),
    /// A sequence.
    Sequence(Sequence),
    /// A mapping.
    Mapping(Mapping),
}

/// The value `get` hands back for a missing key through `value[key]`.
static NULL: Value = Value::Null;

impl Value {
    /// Look up a mapping key (`&str`, `String`, `&Value`) or a sequence index
    /// (`usize`). `None` when the value is not a collection or has no such
    /// entry.
    pub fn get<I: Index>(&self, index: I) -> Option<&Value> {
        index.index_into(self)
    }

    /// The mutable form of [`Value::get`].
    pub fn get_mut<I: Index>(&mut self, index: I) -> Option<&mut Value> {
        index.index_into_mut(self)
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    pub fn as_null(&self) -> Option<()> {
        self.is_null().then_some(())
    }

    pub fn is_bool(&self) -> bool {
        matches!(self, Value::Bool(_))
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn is_number(&self) -> bool {
        matches!(self, Value::Number(_))
    }

    pub fn as_number(&self) -> Option<&Number> {
        match self {
            Value::Number(n) => Some(n),
            _ => None,
        }
    }

    pub fn is_i64(&self) -> bool {
        self.as_i64().is_some()
    }

    pub fn as_i64(&self) -> Option<i64> {
        self.as_number().and_then(Number::as_i64)
    }

    pub fn is_u64(&self) -> bool {
        self.as_u64().is_some()
    }

    pub fn as_u64(&self) -> Option<u64> {
        self.as_number().and_then(Number::as_u64)
    }

    pub fn is_f64(&self) -> bool {
        self.as_number().is_some_and(Number::is_f64)
    }

    /// The number as an `f64`; an integer is converted.
    pub fn as_f64(&self) -> Option<f64> {
        self.as_number().and_then(Number::as_f64)
    }

    pub fn is_string(&self) -> bool {
        matches!(self, Value::String(_))
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn is_sequence(&self) -> bool {
        matches!(self, Value::Sequence(_))
    }

    pub fn as_sequence(&self) -> Option<&Sequence> {
        match self {
            Value::Sequence(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_sequence_mut(&mut self) -> Option<&mut Sequence> {
        match self {
            Value::Sequence(s) => Some(s),
            _ => None,
        }
    }

    pub fn is_mapping(&self) -> bool {
        matches!(self, Value::Mapping(_))
    }

    pub fn as_mapping(&self) -> Option<&Mapping> {
        match self {
            Value::Mapping(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_mapping_mut(&mut self) -> Option<&mut Mapping> {
        match self {
            Value::Mapping(m) => Some(m),
            _ => None,
        }
    }

    /// What kind of node this is, for messages: `null`, `boolean`, `number`,
    /// `string`, `sequence`, `mapping`.
    pub fn kind(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "boolean",
            Value::Number(_) => "number",
            Value::String(_) => "string",
            Value::Sequence(_) => "sequence",
            Value::Mapping(_) => "mapping",
        }
    }

    /// The value as serde's description of an unexpected value.
    pub(crate) fn unexpected(&self) -> serde::de::Unexpected<'_> {
        use serde::de::Unexpected;
        match self {
            Value::Null => Unexpected::Unit,
            Value::Bool(b) => Unexpected::Bool(*b),
            Value::Number(n) => n.unexpected(),
            Value::String(s) => Unexpected::Str(s),
            Value::Sequence(_) => Unexpected::Seq,
            Value::Mapping(_) => Unexpected::Map,
        }
    }
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Value::Null, Value::Null) => true,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Number(a), Value::Number(b)) => a == b,
            (Value::String(a), Value::String(b)) => a == b,
            (Value::Sequence(a), Value::Sequence(b)) => a == b,
            (Value::Mapping(a), Value::Mapping(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for Value {}

/// The discriminant written first by [`Value`]'s `Hash`; the mapping's
/// `&str` lookup key writes the same one for a string (see
/// `mapping::StrKey`), so the two hash alike.
pub(crate) const STRING_HASH_TAG: u8 = 3;

impl Hash for Value {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Value::Null => 0u8.hash(state),
            Value::Bool(b) => {
                1u8.hash(state);
                b.hash(state);
            }
            Value::Number(n) => {
                2u8.hash(state);
                n.hash(state);
            }
            Value::String(s) => {
                STRING_HASH_TAG.hash(state);
                s.as_str().hash(state);
            }
            Value::Sequence(v) => {
                4u8.hash(state);
                v.hash(state);
            }
            Value::Mapping(m) => {
                5u8.hash(state);
                m.hash(state);
            }
        }
    }
}

impl PartialEq<str> for Value {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == Some(other)
    }
}

impl PartialEq<&str> for Value {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == Some(*other)
    }
}

impl PartialEq<String> for Value {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == Some(other.as_str())
    }
}

impl PartialEq<bool> for Value {
    fn eq(&self, other: &bool) -> bool {
        self.as_bool() == Some(*other)
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::String(s.to_owned())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::String(s)
    }
}

impl From<&String> for Value {
    fn from(s: &String) -> Self {
        Value::String(s.clone())
    }
}

impl From<Number> for Value {
    fn from(n: Number) -> Self {
        Value::Number(n)
    }
}

impl From<Mapping> for Value {
    fn from(m: Mapping) -> Self {
        Value::Mapping(m)
    }
}

impl<T: Into<Value>> From<Vec<T>> for Value {
    fn from(v: Vec<T>) -> Self {
        Value::Sequence(v.into_iter().map(Into::into).collect())
    }
}

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(v: Option<T>) -> Self {
        v.map_or(Value::Null, Into::into)
    }
}

impl<T: Into<Value>> FromIterator<T> for Value {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        Value::Sequence(iter.into_iter().map(Into::into).collect())
    }
}

macro_rules! from_number {
    ($($t:ty)*) => {$(
        impl From<$t> for Value {
            fn from(n: $t) -> Self {
                Value::Number(Number::from(n))
            }
        }
    )*};
}

from_number!(i8 i16 i32 i64 isize u8 u16 u32 u64 usize f32 f64);

pub(crate) mod private {
    /// Seals [`super::Index`] and `mapping::Index`.
    pub trait Sealed {}
    impl Sealed for usize {}
    impl Sealed for str {}
    impl Sealed for String {}
    impl Sealed for super::Value {}
    impl<T: ?Sized + Sealed> Sealed for &T {}
}

/// A type that looks into a [`Value`]: a `usize` indexes a sequence (and
/// finds the integer key in a mapping); `&str`, `String` and `&Value` find a
/// mapping key.
///
/// Sealed: it cannot be implemented outside this module.
pub trait Index: private::Sealed {
    #[doc(hidden)]
    fn index_into<'v>(&self, v: &'v Value) -> Option<&'v Value>;
    #[doc(hidden)]
    fn index_into_mut<'v>(&self, v: &'v mut Value) -> Option<&'v mut Value>;
    /// For `value[index] = ...`: a missing mapping key is inserted as null,
    /// and a null value becomes an empty mapping first. Panics on a sequence
    /// index out of bounds or a value that cannot be indexed.
    #[doc(hidden)]
    fn index_or_insert<'v>(&self, v: &'v mut Value) -> &'v mut Value;
}

impl Index for usize {
    fn index_into<'v>(&self, v: &'v Value) -> Option<&'v Value> {
        match v {
            Value::Sequence(s) => s.get(*self),
            Value::Mapping(m) => m.get(Value::from(*self)),
            _ => None,
        }
    }

    fn index_into_mut<'v>(&self, v: &'v mut Value) -> Option<&'v mut Value> {
        match v {
            Value::Sequence(s) => s.get_mut(*self),
            Value::Mapping(m) => m.get_mut(Value::from(*self)),
            _ => None,
        }
    }

    fn index_or_insert<'v>(&self, v: &'v mut Value) -> &'v mut Value {
        match v {
            Value::Sequence(s) => {
                let len = s.len();
                s.get_mut(*self).unwrap_or_else(|| {
                    panic!("cannot access index {self} of a YAML sequence of length {len}")
                })
            }
            Value::Mapping(m) => m.entry(Value::from(*self)).or_insert(Value::Null),
            other => panic!("cannot access index {self} of a YAML {}", other.kind()),
        }
    }
}

fn key_or_insert(key: Value, v: &mut Value) -> &mut Value {
    if v.is_null() {
        *v = Value::Mapping(Mapping::new());
    }
    match v {
        Value::Mapping(m) => m.entry(key).or_insert(Value::Null),
        other => panic!("cannot access key {key:?} in a YAML {}", other.kind()),
    }
}

impl Index for str {
    fn index_into<'v>(&self, v: &'v Value) -> Option<&'v Value> {
        v.as_mapping().and_then(|m| m.get(self))
    }

    fn index_into_mut<'v>(&self, v: &'v mut Value) -> Option<&'v mut Value> {
        v.as_mapping_mut().and_then(|m| m.get_mut(self))
    }

    fn index_or_insert<'v>(&self, v: &'v mut Value) -> &'v mut Value {
        key_or_insert(Value::from(self), v)
    }
}

impl Index for String {
    fn index_into<'v>(&self, v: &'v Value) -> Option<&'v Value> {
        self.as_str().index_into(v)
    }

    fn index_into_mut<'v>(&self, v: &'v mut Value) -> Option<&'v mut Value> {
        self.as_str().index_into_mut(v)
    }

    fn index_or_insert<'v>(&self, v: &'v mut Value) -> &'v mut Value {
        self.as_str().index_or_insert(v)
    }
}

impl Index for Value {
    fn index_into<'v>(&self, v: &'v Value) -> Option<&'v Value> {
        v.as_mapping().and_then(|m| m.get(self))
    }

    fn index_into_mut<'v>(&self, v: &'v mut Value) -> Option<&'v mut Value> {
        v.as_mapping_mut().and_then(|m| m.get_mut(self))
    }

    fn index_or_insert<'v>(&self, v: &'v mut Value) -> &'v mut Value {
        key_or_insert(self.clone(), v)
    }
}

impl<T: ?Sized + Index> Index for &T {
    fn index_into<'v>(&self, v: &'v Value) -> Option<&'v Value> {
        (**self).index_into(v)
    }

    fn index_into_mut<'v>(&self, v: &'v mut Value) -> Option<&'v mut Value> {
        (**self).index_into_mut(v)
    }

    fn index_or_insert<'v>(&self, v: &'v mut Value) -> &'v mut Value {
        (**self).index_or_insert(v)
    }
}

/// `value["key"]` / `value[0]`: null when there is no such entry.
impl<I: Index> std::ops::Index<I> for Value {
    type Output = Value;

    fn index(&self, index: I) -> &Value {
        index.index_into(self).unwrap_or(&NULL)
    }
}

/// `value["key"] = ...`: see [`Index::index_or_insert`].
impl<I: Index> std::ops::IndexMut<I> for Value {
    fn index_mut(&mut self, index: I) -> &mut Value {
        index.index_or_insert(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, Value)]) -> Value {
        let mut m = Mapping::new();
        for (k, v) in pairs {
            m.insert(Value::from(*k), v.clone());
        }
        Value::Mapping(m)
    }

    #[test]
    fn accessors_answer_only_for_their_own_kind() {
        let s = Value::from("x");
        assert_eq!(s.as_str(), Some("x"));
        assert!(s.is_string() && !s.is_null() && s.as_bool().is_none());
        assert_eq!(Value::from(true).as_bool(), Some(true));
        assert_eq!(Value::from(7u8).as_u64(), Some(7));
        assert_eq!(Value::from(-7i8).as_i64(), Some(-7));
        assert_eq!(Value::from(-7i8).as_u64(), None);
        assert_eq!(Value::from(2u8).as_f64(), Some(2.0));
        assert!(Value::from(1.5).is_f64());
        assert!(!Value::from(1u8).is_f64());
        assert!(Value::default().is_null());
        assert_eq!(Value::from(None::<&str>), Value::Null);
        assert_eq!(
            Value::from(vec!["a", "b"]).as_sequence().map(Vec::len),
            Some(2)
        );
        // a number-like string is a string, not a number
        assert_eq!(Value::from("5").as_u64(), None);
    }

    #[test]
    fn get_looks_up_keys_and_indexes() {
        let v = map(&[("a", Value::from(vec![1u8, 2]))]);
        assert_eq!(v.get("a").and_then(|a| a.get(1)), Some(&Value::from(2u8)));
        assert_eq!(v.get(String::from("a")), v.get("a"));
        assert_eq!(v.get(Value::from("a")), v.get("a"));
        assert!(v.get("b").is_none());
        assert!(v.get(0).is_none(), "no integer key 0");
        assert!(Value::from("s").get("a").is_none());
        assert_eq!(v["a"][0], Value::from(1u8));
        assert_eq!(v["nope"]["deeper"], Value::Null);
        // an integer key is found by a usize index
        let mut m = Mapping::new();
        m.insert(Value::from(3u8), Value::from("three"));
        assert_eq!(Value::Mapping(m).get(3), Some(&Value::from("three")));
    }

    #[test]
    fn index_mut_inserts_and_turns_null_into_a_mapping() {
        let mut v = Value::Null;
        v["a"]["b"] = Value::from(1u8);
        assert_eq!(v, map(&[("a", map(&[("b", Value::from(1u8))]))]));
        *v.get_mut("a").unwrap().get_mut("b").unwrap() = Value::from(2u8);
        assert_eq!(v["a"]["b"], Value::from(2u8));
    }

    #[test]
    #[should_panic(expected = "cannot access key")]
    fn index_mut_on_a_scalar_panics() {
        let mut v = Value::from("s");
        v["a"] = Value::Null;
    }

    #[test]
    fn comparisons_with_plain_types() {
        let a = Value::from("a");
        let owned = String::from("a");
        assert!(a == "a");
        assert!(a == *"a");
        assert!(a == owned);
        let t = Value::from(true);
        assert!(t == true);
        let text = Value::from("true");
        assert!(text != true);
    }
}
