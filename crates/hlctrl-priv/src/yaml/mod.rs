//! The YAML layer: the one place in the workspace that names the YAML
//! library (`serde_saphyr`). Every reader and writer of YAML goes through
//! it, so that how a scalar is typed, what a duplicate key or a tag does, and
//! how output is laid out are decided once.
//!
//! # Reading
//!
//! A read names a [`Profile`]:
//!
//! - [`Profile::Config`]: a typed configuration file (node policy, the
//!   `.hlctrl.yaml` marker, `server.yaml`). A merge key `<<` is refused, and
//!   the size budget is tight.
//! - [`Profile::Document`]: a document read as it is written, typically a
//!   compose file into a [`Value`]. `<<` is an ordinary key.
//! - [`Profile::DocumentMerged`]: the same, with merge keys applied (the
//!   document as compose itself reads it): a local key beats a merged one,
//!   in `<<: [a, b]` the earlier map wins, a merge inside a merged anchor is
//!   applied too, and only a plain `<<` is a merge key. A merge of a scalar,
//!   a null, or a list holding anything but mappings is refused.
//!
//! All three read YAML 1.2 core-schema scalars into an untyped value:
//! booleans are `true`/`True`/`TRUE`/`false`/`False`/`FALSE` only (`yes`,
//! `on` are strings); integers are decimal, `0x`, `0o` and `0b` (`+1`
//! included); a decimal with a leading zero (`0644`) or any spelling with an
//! underscore (`1_000`) is a string; `.inf`, `-.inf` and `.nan` are floats;
//! `null`, `~` and an empty node are null; anything else plain (`1:30`, a
//! date) is a string. A typed target is stricter about a leading zero (a
//! typed integer refuses `0644`) and laxer about quoting and underscores
//! (see the differences below). A duplicate key is refused in every
//! mapping. Aliases are expanded; more than one document is refused. A
//! leading byte order mark is accepted, one inside the document refused. A
//! `!!binary` node is read as its text, not decoded.
//!
//! [`from_str`] refuses an empty document (empty, whitespace, comments, a
//! bare `---`: [`Error::Empty`]) and [`from_str_opt`] reads it, or a null
//! one, as `None`. [`value`] and [`value_merged`] read into a [`Value`] (an
//! empty document is [`Value::Null`]) and also refuse a plain integer past
//! the 64-bit range rather than reading it as a float. [`from_value`] reads a
//! typed value out of a [`Value`].
//!
//! What the deserializer does not check itself, a pre-pass over the
//! parser's events does ([`scan`]): emptiness, the merge refusals above, and,
//! when a reader asks through [`Rules`], refused tags and leading-zero
//! integers.
//!
//! The lexical checks of [`crate::yaml_guard`] (no anchor or alias at all,
//! keys that differ only in scalar type) are not part of a read here: a
//! loader that wants them runs them on the text first.
//!
//! # Tags
//!
//! The document model has no tagged node. A tag on a node is ignored by
//! every profile: `version: !foo 1` reads `1`, and a core-schema tag types
//! its node as it says (`!!str 1` is the string `"1"`). A reader that must
//! not ignore tags refuses them first with [`scan::tags`] (or
//! [`Rules::tags`]), naming the local tags it accepts. Tags stay ignored by
//! default because that is what the configuration loaders did; refusing
//! them is a per-reader choice.
//!
//! # Errors
//!
//! A message is one line, in the library's user wording, ending `at line L,
//! column C` when the position is known ([`Error::line`], [`Error::column`]).
//! A type error names what was expected, never the value found: `invalid
//! u32`, `expected string scalar`, `unknown field \`zz\``, `duplicate mapping
//! key \`n\` is not allowed here`. [`Error`] is `Send + Sync`.
//!
//! # Writing
//!
//! [`to_string`] writes block style with two-space steps, sequences under a
//! key not indented (`key:\n- a`), no document marker, `{}`/`[]` for empty
//! collections, `|`/`|-` for multi-line strings, and never folds a long
//! line. A string that a YAML 1.2 or 1.1 reader would take for another type
//! is double-quoted: `"on"`, `"y"`, `"0644"`, `"1.0"`, `"null"`, `"~"`,
//! `"1:30"`, `"10.0.0.1"`, also as a key (`"n": x`). Null is `null`; a float
//! is its shortest round-trip form with a fraction (`1000.0`), in exponent
//! form past that (`1.0e+16`).
//!
//! # Characterized differences vs serde_yaml_ng
//!
//! The reader and writer this layer replaces is `serde_yaml_ng`. Where the
//! two differ (each pinned by a test here or in `tests/yaml_corpus.rs`):
//!
//! - **Tags are not kept.** `serde_yaml_ng`'s value held a tagged node, so a
//!   tag survived a read and a write (`reset: !reset []`); here it is
//!   dropped on read. A tagged key and its untagged twin are therefore a
//!   duplicate. A global tag no longer makes a scalar a string, and a
//!   `!!timestamp` node is refused.
//! - **Null is not a string.** `serde_yaml_ng` handed a `String` field the
//!   source text of a null (`~`, `null`, or `""` for an empty node). Here a
//!   null into a `String` is refused (the library has no option for it); a
//!   field that may be null is an `Option<String>`. A number or a boolean
//!   into a `String` field is still its text (`5` is `"5"`).
//! - **Typed scalars ignore quoting.** A typed integer, float or boolean
//!   accepts a quoted spelling (`"1000"`, `'true'`, `'.inf'`) and an
//!   integer an underscore (`1_000`), where `serde_yaml_ng` refused both as
//!   strings. `!!str 5` into an integer is refused, where it was read.
//! - **Duplicate keys are refused in every mapping**, including a typed
//!   `BTreeMap`/`HashMap`, where `serde_yaml_ng` kept the last value. A
//!   non-integer scalar key is compared by its text, so `true` and `"true"`,
//!   `1.0` and `"1.0"` are the same key (integer keys by value: `0x1F` and
//!   `31` collide, `1` and `"1"` do not).
//! - **An empty document into a typed value** is [`Error::Empty`] (or `None`
//!   through [`from_str_opt`]), where `serde_yaml_ng` read it as an empty
//!   mapping and reported the first missing field. A lone `...` is an empty
//!   document, where it was a syntax error.
//! - **Merging** (in [`Profile::DocumentMerged`], replacing
//!   `serde_yaml_ng`'s `Value::apply_merge`): a quoted `'<<'` is an ordinary
//!   key (it was merged); a merge inside a merged anchor is applied (it was
//!   left as a `<<` key); two `<<` keys in one mapping both merge (it was a
//!   duplicate key).
//! - **NEL (U+0085) is a character, not a line break** (YAML 1.2): kept in a
//!   quoted scalar, where `serde_yaml_ng` (YAML 1.1) folded it into a space,
//!   and in a plain one, where it was a syntax error. U+2028/U+2029 are
//!   kept, and a space before them is no longer dropped. A raw C0 control
//!   character or DEL is still refused, as "unexpected character" rather
//!   than "control characters are not allowed".
//! - **A `|` block that ends the text without a line break** gains one
//!   (`"x\n"`, where `serde_yaml_ng` read `"x"`).
//! - **A float literal past `f64`** (`1e400`) is `.inf`, where it was a
//!   string.
//! - **Leniency of the library's parser**: `: : :` reads as nested
//!   empty-key mappings, where it was a syntax error.
//! - **Error messages** are the library's (see Errors): they no longer quote
//!   the value found and do not name the field path.
//! - **Output**: a quoted string uses double quotes (`"0644"`, not
//!   `'0644'`); YAML 1.1 spellings (`on`, `yes`, `y`, `n`, `1:30`) and
//!   dotted numbers (`10.0.0.1`) are quoted where `serde_yaml_ng` left them
//!   plain, keys included (`"y": x`, `"inf": .inf`); a float past the plain
//!   range is `1.0e+16` where it was `1e16` ([`Number`]'s `Display` keeps
//!   `1e16`).
//!
//! The YAML library is pinned to an exact version in the workspace manifest:
//! its option defaults decide much of the above, so an upgrade is re-checked
//! against this module's tests.

mod de;
mod error;
mod mapping;
mod number;
pub mod scan;
mod ser;
mod value;

pub use error::{EmitError, Error, ParseError};
pub use mapping::{Entry, IntoIter, Iter, IterMut, Keys, Mapping, Values, ValuesMut};
pub use number::Number;
pub use scan::{Rules, Summary, TagSite};
pub use ser::to_string;
pub use value::{Index, Sequence, Value};

use serde::de::DeserializeOwned;
use serde_saphyr::{DuplicateKeyPolicy, MergeKeyPolicy, NonFiniteFloatPolicy};

/// How a text is read: see the module docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// A typed configuration file: `<<` refused, a tight size budget.
    Config,
    /// A document as written: `<<` is an ordinary key.
    Document,
    /// A document with merge keys applied: a local key beats a merged one,
    /// and in `<<: [a, b]` the earlier map wins.
    DocumentMerged,
}

/// The size budget of a [`Profile::Config`] read. Configuration files are
/// small; this bounds the work a hostile one can cause.
const CONFIG_MAX_NODES: usize = 100_000;
const CONFIG_MAX_EVENTS: usize = 200_000;
const MAX_DEPTH: usize = 64;

impl Profile {
    /// The library's options for this profile, built fresh per read (they
    /// hold reference-counted callbacks, so they are neither `Send` nor
    /// `Sync`).
    fn options(self) -> serde_saphyr::Options {
        let mut options = serde_saphyr::options! {
            // One-line messages: no source snippet is ever rendered.
            with_snippet: false,
            duplicate_keys: DuplicateKeyPolicy::Error,
            // YAML 1.2 booleans only.
            strict_booleans: true,
            // `0644` and `1_000` stay strings when untyped.
            leading_zero_numbers_as_strings: true,
            underscored_numbers_as_strings: true,
            legacy_octal_numbers: false,
            // `.inf`/`.nan` into an untyped value are floats.
            non_finite_float_policy: NonFiniteFloatPolicy::PassThrough,
            // `!!binary` is read as its text.
            ignore_binary_tag_for_string: true,
            // Tags are ignored, not refused (see the module docs, "Tags").
            reject_unsupported_tags: false,
            no_schema: false,
            merge_keys: MergeKeyPolicy::AsOrdinary,
        };
        match self {
            Profile::Config => {
                options.merge_keys = MergeKeyPolicy::Error;
                options.budget = serde_saphyr::budget! {
                    max_nodes: CONFIG_MAX_NODES,
                    max_events: CONFIG_MAX_EVENTS,
                    max_depth: MAX_DEPTH,
                };
            }
            Profile::Document => {}
            Profile::DocumentMerged => options.merge_keys = MergeKeyPolicy::Merge,
        }
        options
    }

    /// The pre-pass rules every read of this profile applies.
    fn rules(self) -> Rules<'static> {
        Rules {
            // The library merges a null as nothing; a null merge is refused.
            strict_merge: self == Profile::DocumentMerged,
            ..Rules::default()
        }
    }
}

fn parse<T: DeserializeOwned>(text: &str, profile: Profile) -> Result<T, Error> {
    serde_saphyr::from_str_with_options(text, profile.options()).map_err(Error::parse)
}

/// Read `text` as a `T`. An empty document is [`Error::Empty`].
pub fn from_str<T: DeserializeOwned>(text: &str, profile: Profile) -> Result<T, Error> {
    from_str_with(text, profile, &Rules::default())
}

/// [`from_str`], refusing first what `rules` name (in one pre-pass).
pub fn from_str_with<T: DeserializeOwned>(
    text: &str,
    profile: Profile,
    rules: &Rules<'_>,
) -> Result<T, Error> {
    let summary = scan::check(text, &rules.union(profile.rules()))?;
    if !summary.has_content {
        return Err(Error::Empty);
    }
    parse(text, profile)
}

/// Read `text` as a `T`, or `None` when the document is empty or null.
pub fn from_str_opt<T: DeserializeOwned>(text: &str, profile: Profile) -> Result<Option<T>, Error> {
    from_str_opt_with(text, profile, &Rules::default())
}

/// [`from_str_opt`], refusing first what `rules` name.
pub fn from_str_opt_with<T: DeserializeOwned>(
    text: &str,
    profile: Profile,
    rules: &Rules<'_>,
) -> Result<Option<T>, Error> {
    let summary = scan::check(text, &rules.union(profile.rules()))?;
    if !summary.has_content {
        return Ok(None);
    }
    parse(text, profile)
}

/// [`from_str`] over bytes, which must be UTF-8.
pub fn from_slice<T: DeserializeOwned>(bytes: &[u8], profile: Profile) -> Result<T, Error> {
    from_str(
        std::str::from_utf8(bytes).map_err(Error::Encoding)?,
        profile,
    )
}

/// Read `text` into a [`Value`] with `profile` and `rules`. An empty document
/// is [`Value::Null`]; a plain integer past the 64-bit range is refused.
pub fn parse_value(text: &str, profile: Profile, rules: &Rules<'_>) -> Result<Value, Error> {
    let rules = rules.union(Rules {
        int_range: true,
        ..Rules::default()
    });
    let summary = scan::check(text, &rules.union(profile.rules()))?;
    if !summary.has_content {
        return Ok(Value::Null);
    }
    parse(text, profile)
}

/// A document as written ([`Profile::Document`]) into a [`Value`].
pub fn value(text: &str) -> Result<Value, Error> {
    parse_value(text, Profile::Document, &Rules::default())
}

/// A document with merge keys applied ([`Profile::DocumentMerged`]) into a
/// [`Value`].
pub fn value_merged(text: &str) -> Result<Value, Error> {
    parse_value(text, Profile::DocumentMerged, &Rules::default())
}

/// Read a `T` out of a [`Value`]. A unit enum variant is a string, any other
/// variant a one-key mapping.
pub fn from_value<T: DeserializeOwned>(value: Value) -> Result<T, Error> {
    T::deserialize(value)
}

/// A serde `deserialize_with` for a field whose null is its default, as an
/// absent key is: a bare `key:` (or `key: ~`) for a list, a map or a table
/// of optional fields reads as empty. A typed read of null into a collection
/// is otherwise refused.
///
/// ```ignore
/// #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
/// roots: BTreeMap<String, Root>,
/// ```
///
/// # Errors
///
/// What `T`'s own deserialization refuses.
pub fn null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de> + Default,
{
    <Option<T> as serde::Deserialize>::deserialize(d).map(Option::unwrap_or_default)
}

#[cfg(test)]
mod tests;
