//! A YAML mapping: keys in the order they were read or inserted.

use std::collections::hash_map::DefaultHasher;
use std::fmt;
use std::hash::{Hash, Hasher};

use indexmap::{Equivalent, IndexMap};

use super::Value;
use super::value::{STRING_HASH_TAG, private};

/// The entry API of a [`Mapping`]: `or_insert`, `or_insert_with`,
/// `or_default`, `and_modify`, `key`, and the occupied and vacant variants.
pub type Entry<'a> = indexmap::map::Entry<'a, Value, Value>;
/// An iterator over a mapping's entries, in order.
pub type Iter<'a> = indexmap::map::Iter<'a, Value, Value>;
/// A mutable iterator over a mapping's entries, in order.
pub type IterMut<'a> = indexmap::map::IterMut<'a, Value, Value>;
/// An owning iterator over a mapping's entries, in order.
pub type IntoIter = indexmap::map::IntoIter<Value, Value>;
/// An iterator over a mapping's keys, in order.
pub type Keys<'a> = indexmap::map::Keys<'a, Value, Value>;
/// An iterator over a mapping's values, in order.
pub type Values<'a> = indexmap::map::Values<'a, Value, Value>;
/// A mutable iterator over a mapping's values, in order.
pub type ValuesMut<'a> = indexmap::map::ValuesMut<'a, Value, Value>;

/// A YAML mapping from [`Value`] keys to [`Value`]s.
///
/// Iteration follows insertion order (the document's order for a parsed
/// mapping). Equality and hashing ignore that order: two mappings with the
/// same entries are equal however they were built.
#[derive(Clone, Default)]
pub struct Mapping {
    map: IndexMap<Value, Value>,
}

/// A `&str` lookup key that hashes and compares like `Value::String`, so a
/// string key is found without building a `Value`.
struct StrKey<'a>(&'a str);

impl Hash for StrKey<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        STRING_HASH_TAG.hash(state);
        self.0.hash(state);
    }
}

impl Equivalent<Value> for StrKey<'_> {
    fn equivalent(&self, key: &Value) -> bool {
        key.as_str() == Some(self.0)
    }
}

/// A key a [`Mapping`] can be searched by: `&str`, `String`, or `&Value`.
///
/// Sealed: it cannot be implemented outside this module.
pub trait Index: private::Sealed {
    #[doc(hidden)]
    fn position(&self, map: &IndexMap<Value, Value>) -> Option<usize>;
}

impl Index for Value {
    fn position(&self, map: &IndexMap<Value, Value>) -> Option<usize> {
        map.get_index_of(self)
    }
}

impl Index for str {
    fn position(&self, map: &IndexMap<Value, Value>) -> Option<usize> {
        map.get_index_of(&StrKey(self))
    }
}

impl Index for String {
    fn position(&self, map: &IndexMap<Value, Value>) -> Option<usize> {
        self.as_str().position(map)
    }
}

impl<T: ?Sized + Index> Index for &T {
    fn position(&self, map: &IndexMap<Value, Value>) -> Option<usize> {
        (**self).position(map)
    }
}

impl Mapping {
    pub fn new() -> Self {
        Mapping::default()
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Mapping {
            map: IndexMap::with_capacity(capacity),
        }
    }

    /// Insert `k` -> `v`. A new key goes last; an existing key keeps its
    /// place and its old value is returned.
    pub fn insert(&mut self, k: Value, v: Value) -> Option<Value> {
        self.map.insert(k, v)
    }

    pub fn contains_key<I: Index>(&self, index: I) -> bool {
        index.position(&self.map).is_some()
    }

    pub fn get<I: Index>(&self, index: I) -> Option<&Value> {
        let i = index.position(&self.map)?;
        self.map.get_index(i).map(|(_, v)| v)
    }

    pub fn get_mut<I: Index>(&mut self, index: I) -> Option<&mut Value> {
        let i = index.position(&self.map)?;
        self.map.get_index_mut(i).map(|(_, v)| v)
    }

    /// The key and value of `index`, when present.
    pub fn get_key_value<I: Index>(&self, index: I) -> Option<(&Value, &Value)> {
        let i = index.position(&self.map)?;
        self.map.get_index(i)
    }

    pub fn entry(&mut self, k: Value) -> Entry<'_> {
        self.map.entry(k)
    }

    /// Remove a key, moving the last entry into its place (O(1); the order
    /// of the remaining entries changes). [`Mapping::shift_remove`] keeps it.
    pub fn remove<I: Index>(&mut self, index: I) -> Option<Value> {
        self.swap_remove(index)
    }

    /// [`Mapping::remove`], returning the key too.
    pub fn remove_entry<I: Index>(&mut self, index: I) -> Option<(Value, Value)> {
        let i = index.position(&self.map)?;
        self.map.swap_remove_index(i)
    }

    pub fn swap_remove<I: Index>(&mut self, index: I) -> Option<Value> {
        self.remove_entry(index).map(|(_, v)| v)
    }

    /// Remove a key, shifting the later entries down (O(n); the order of the
    /// remaining entries is kept).
    pub fn shift_remove<I: Index>(&mut self, index: I) -> Option<Value> {
        self.shift_remove_entry(index).map(|(_, v)| v)
    }

    pub fn shift_remove_entry<I: Index>(&mut self, index: I) -> Option<(Value, Value)> {
        let i = index.position(&self.map)?;
        self.map.shift_remove_index(i)
    }

    /// Keep only the entries `keep` says yes to, in their order.
    pub fn retain<F: FnMut(&Value, &mut Value) -> bool>(&mut self, keep: F) {
        self.map.retain(keep);
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn clear(&mut self) {
        self.map.clear();
    }

    pub fn iter(&self) -> Iter<'_> {
        self.map.iter()
    }

    pub fn iter_mut(&mut self) -> IterMut<'_> {
        self.map.iter_mut()
    }

    pub fn keys(&self) -> Keys<'_> {
        self.map.keys()
    }

    pub fn values(&self) -> Values<'_> {
        self.map.values()
    }

    pub fn values_mut(&mut self) -> ValuesMut<'_> {
        self.map.values_mut()
    }
}

impl PartialEq for Mapping {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().all(|(k, v)| other.get(k) == Some(v))
    }
}

impl Eq for Mapping {}

impl Hash for Mapping {
    /// Order-independent: the entries' own hashes are combined with XOR.
    fn hash<H: Hasher>(&self, state: &mut H) {
        let mut combined = 0u64;
        for (k, v) in self {
            let mut h = DefaultHasher::new();
            k.hash(&mut h);
            v.hash(&mut h);
            combined ^= h.finish();
        }
        state.write_usize(self.len());
        state.write_u64(combined);
    }
}

impl fmt::Debug for Mapping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Mapping ")?;
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<'a> IntoIterator for &'a Mapping {
    type Item = (&'a Value, &'a Value);
    type IntoIter = Iter<'a>;

    fn into_iter(self) -> Iter<'a> {
        self.iter()
    }
}

impl<'a> IntoIterator for &'a mut Mapping {
    type Item = (&'a Value, &'a mut Value);
    type IntoIter = IterMut<'a>;

    fn into_iter(self) -> IterMut<'a> {
        self.iter_mut()
    }
}

impl IntoIterator for Mapping {
    type Item = (Value, Value);
    type IntoIter = IntoIter;

    fn into_iter(self) -> IntoIter {
        self.map.into_iter()
    }
}

impl FromIterator<(Value, Value)> for Mapping {
    fn from_iter<I: IntoIterator<Item = (Value, Value)>>(iter: I) -> Self {
        Mapping {
            map: iter.into_iter().collect(),
        }
    }
}

impl Extend<(Value, Value)> for Mapping {
    fn extend<I: IntoIterator<Item = (Value, Value)>>(&mut self, iter: I) {
        self.map.extend(iter);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(pairs: &[(&str, u8)]) -> Mapping {
        pairs
            .iter()
            .map(|(k, v)| (Value::from(*k), Value::from(*v)))
            .collect()
    }

    fn hash(v: &Mapping) -> u64 {
        let mut h = DefaultHasher::new();
        v.hash(&mut h);
        h.finish()
    }

    fn keys(map: &Mapping) -> Vec<&str> {
        map.keys().filter_map(Value::as_str).collect()
    }

    #[test]
    fn insertion_order_is_kept_and_equality_ignores_it() {
        let a = m(&[("z", 1), ("a", 2), ("m", 3)]);
        assert_eq!(keys(&a), ["z", "a", "m"]);
        let b = m(&[("a", 2), ("m", 3), ("z", 1)]);
        assert_eq!(a, b);
        assert_eq!(hash(&a), hash(&b));
        assert_ne!(a, m(&[("z", 1), ("a", 2)]));
        assert_ne!(a, m(&[("z", 1), ("a", 2), ("m", 4)]));
    }

    #[test]
    fn lookups_by_str_string_and_value_agree() {
        let mut a = m(&[("k", 1)]);
        assert!(a.contains_key("k"));
        assert!(a.contains_key(String::from("k")));
        assert!(a.contains_key(Value::from("k")));
        assert!(!a.contains_key(Value::from(1u8)));
        assert_eq!(a.get("k"), Some(&Value::from(1u8)));
        *a.get_mut("k").unwrap() = Value::from(9u8);
        assert_eq!(
            a.get_key_value("k"),
            Some((&Value::from("k"), &Value::from(9u8)))
        );
        // a non-string key is not found by its spelling
        let mut b = Mapping::new();
        b.insert(Value::from(1u8), Value::Null);
        assert!(!b.contains_key("1"));
        assert!(b.contains_key(Value::from(1u8)));
    }

    #[test]
    fn insert_keeps_an_existing_key_in_place() {
        let mut a = m(&[("a", 1), ("b", 2)]);
        assert_eq!(
            a.insert(Value::from("a"), Value::from(5u8)),
            Some(Value::from(1u8))
        );
        assert_eq!(keys(&a), ["a", "b"]);
        assert_eq!(a.get("a"), Some(&Value::from(5u8)));
    }

    #[test]
    fn remove_swaps_and_shift_remove_keeps_order() {
        let mut a = m(&[("a", 1), ("b", 2), ("c", 3)]);
        assert_eq!(a.remove("a"), Some(Value::from(1u8)));
        assert_eq!(keys(&a), ["c", "b"]);
        let mut b = m(&[("a", 1), ("b", 2), ("c", 3)]);
        assert_eq!(b.shift_remove("a"), Some(Value::from(1u8)));
        assert_eq!(keys(&b), ["b", "c"]);
        assert_eq!(b.remove("nope"), None);
        assert_eq!(
            b.remove_entry("b"),
            Some((Value::from("b"), Value::from(2u8)))
        );
    }

    #[test]
    fn entry_retain_and_iteration() {
        let mut a = Mapping::new();
        a.entry(Value::from("l"))
            .or_insert_with(|| Value::Sequence(Vec::new()))
            .as_sequence_mut()
            .unwrap()
            .push(Value::from("x"));
        a.entry(Value::from("l"))
            .or_insert_with(|| unreachable!("occupied"))
            .as_sequence_mut()
            .unwrap()
            .push(Value::from("y"));
        assert_eq!(a.get("l"), Some(&Value::from(vec!["x", "y"])));
        a.insert(Value::from("n"), Value::from(1u8));
        a.retain(|k, _| k != "l");
        assert_eq!(keys(&a), ["n"]);
        for (_, v) in &mut a {
            *v = Value::Null;
        }
        assert_eq!(a.values().collect::<Vec<_>>(), [&Value::Null]);
        assert_eq!(a.len(), 1);
        a.clear();
        assert!(a.is_empty());
    }
}
