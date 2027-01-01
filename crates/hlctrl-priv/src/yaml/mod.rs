//! The YAML layer: the one place in the workspace that names the YAML
//! library (`serde_saphyr`). Every reader and writer of YAML goes through
//! it, so that how a scalar is typed, what a duplicate key or a tag does, and
//! how output is laid out are decided once.
//!
//! Two event walkers in `hlctrl-core` are the exception: the standards
//! check's YAML locator (`standards::yaml`) and the redaction scan
//! (`files::redact::scan`) need byte positions, so they read the parser's
//! events through `saphyr-parser` directly. Neither builds a value; every
//! value is read through this layer.
//!
//! # Reading
//!
//! A comment is read as syntax and never captured, so how many a file holds,
//! or where, does not decide whether it is valid: the parser's cap on
//! buffered comments (a run of comments between a key and its block value
//! counts against it) never applies. This holds in every build, whichever
//! crate turns the library's `comments` feature on.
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
//! - [`Profile::Generic`]: a YAML file compose does not read (any `.yaml`
//!   a file tool validates that is not a compose file): as
//!   [`Profile::Document`], except that a raw NEL, U+2028 or U+2029 is a
//!   character (see Numbers and scalars below).
//!
//! All four read YAML 1.2 core-schema scalars into an untyped value:
//! booleans are `true`/`True`/`TRUE`/`false`/`False`/`FALSE` only (`yes`,
//! `on` are strings); integers are decimal, `0x`, `0o` and `0b` (`+1`
//! included); a decimal with a leading zero (`0644`) or any spelling with
//! an underscore (`1_000`) or an upper-case radix prefix (`0X1F`) is a
//! string; `.inf`, `-.inf` and `.nan` are floats; `null`, `~` and an empty
//! node are null; anything else plain (`1:30`, a date) is a string. A typed
//! target is stricter about a leading zero (a typed integer refuses `0644`)
//! and laxer about quoting, underscores and the prefix's case (see
//! Behaviour below). A duplicate key is refused in every mapping. Aliases
//! are expanded; more than one document is refused. A leading byte order
//! mark is accepted, one inside the document refused. A `!!binary` node is
//! read as its text, not decoded.
//!
//! [`from_str`] refuses an empty document (empty, whitespace, comments, a
//! bare `---`: [`Error::Empty`]) and [`from_str_opt`] reads it, or a null
//! one, as `None`. [`value`] and [`value_merged`] read into a [`Value`] (an
//! empty document is [`Value::Null`]) and also refuse a plain integer past
//! the 64-bit range rather than reading it as a float. [`from_value`] reads a
//! typed value out of a [`Value`].
//!
//! What the deserializer does not check itself, a pre-pass over the
//! parser's events does ([`scan`]): emptiness, the merge refusals above, the
//! integer range of an untyped read, and, when a reader asks through
//! [`Rules`], refused tags and leading-zero integers.
//!
//! The checks of [`crate::yaml_guard`] (no anchor or alias at all, keys that
//! differ only in scalar type) are not part of a read here: a loader that
//! wants them runs them on the text first. A loader of a compose file that
//! refuses anchors and aliases asks [`scan::anchor_or_alias`], which judges
//! by the parser's events: a `*` or `&` in a comment or a scalar
//! (`*/6 * * *`, `groups[*]`, `&&`) is data, a real anchor, alias or merge
//! alias is found with its line and column.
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
//! # Behaviour
//!
//! What each profile accepts and refuses, and how a typed read treats the
//! scalars it is given. Each point is pinned by a test here or in
//! `tests/yaml_corpus.rs`.
//!
//! ## Typed scalars
//!
//! A typed integer, float or boolean accepts a quoted spelling (`"1000"`,
//! `'true'`, `'.inf'`) and an integer an underscore (`1_000`) or an
//! upper-case radix prefix (`0X1F`): a typed field reads the text it is
//! given, whatever its quoting. A tag does not widen that: into an integer,
//! `!!str 5` and `! 5` (a standalone `!` makes a string) are refused. A
//! leading-zero integer (`0644`, `-01`) into an integer or float field is
//! refused, so is an integer past the field's range, a float for an
//! integer, and a YAML 1.1 boolean (`yes`, `on`, `y`, `1`) for a boolean;
//! the capitalized `True` and `FALSE` are booleans. A float field takes any
//! integer spelling (`0x10` is `16.0`). Reading one number so changes no
//! other scalar: an untyped `1_000` beside it stays a string (only an alias
//! of that very number sees its plain spelling). A number in a block scalar
//! must have the plain spelling. A number or a boolean into a
//! `String` field is its text (`5`, `true`, `0x1F`, `0644`, `1.50` keep
//! their spelling).
//!
//! ## Null
//!
//! A null into a `String` is refused (`~`, `null` or an empty node); a field
//! that may be null is an `Option<String>`, which reads it as `None`. A null
//! into a collection (a list, a map or a table) is refused too, unless the
//! field is read with [`null_default`], which makes a bare `key:` or `key: ~`
//! the type's default, as an absent key is. A document that is itself null is
//! refused by a typed read of a mapping and is `None` through
//! [`from_str_opt`].
//!
//! ## Duplicate keys
//!
//! A duplicate key is refused in every mapping, a typed
//! `BTreeMap`/`HashMap` included (none keeps the last value). A tag on a
//! key is ignored, so a tagged key and its untagged twin are duplicates (a
//! typed map does not find the pair when the tagged key is reached through an
//! alias or a merge; a [`Value`] does). A
//! non-integer scalar key is compared by its text, so `true` and `"true"`,
//! `1.0` and `"1.0"`, `True` and `"True"` are the same key; integer keys
//! are compared by value (`0x1F` and `31` collide) and `1` and `"1"` do
//! not, nor `1000` and `1_000`, or `31` and `0X1F`, in a read into a
//! [`Value`]. A loader that must also refuse an integer key beside its
//! quoted spelling (`123` and `"123"`, `~` and `"null"`) runs
//! [`crate::yaml_guard`] on the text first; its collision check is [`scan::duplicate_key`], a walk over
//! the parser's events that does not depend on the deserializer's own rule.
//!
//! ## Tags
//!
//! The document model has no tagged node, and every profile ignores a tag
//! (`version: !foo 1` reads `1`) unless the reader refuses it first with
//! [`scan::tags`] (or [`Rules::tags`]), naming the local tags it accepts;
//! that is a per-reader choice. A tag is not kept: `reset: !reset []` reads
//! as `reset: []`, and a tagged node is the value it holds. A core-schema
//! tag types its node as it says (`!!str 1` is the string `"1"`) and is
//! refused where the text is not of that type (`!!null x`); a local tag of
//! the same name (`!str`, `!null`) is a local tag like any other. A global
//! tag (`%TAG`) is ignored, and a `!!timestamp` scalar is refused
//! ([`Error::Tag`]). A tagged null (`!reset null`, a bare `!reset`) is a null,
//! so an `Option` reads it as `None`. One typed target does see a local tag:
//! an enum takes one that names a variant as that variant. A writer that
//! edits a text and must not lose a tag reads the tags with
//! [`scan::tag_sites`] before and after the edit and checks that none
//! moved, appeared or vanished ([`TagSite::exists_in`]).
//!
//! ## Merge keys, anchors and aliases
//!
//! [`Profile::Config`] refuses a `<<` key outright. [`Profile::Document`]
//! reads it as an ordinary key. [`Profile::DocumentMerged`] applies it, as
//! compose does:
//!
//! - only a plain `<<` is a merge key: a quoted `'<<'` is an ordinary key;
//! - a local key beats a merged one, and in `<<: [a, b]` the earlier map wins;
//! - a merge inside a merged anchor is applied;
//! - two `<<` keys in one mapping both merge;
//! - a merge of a scalar, a null (`<<:`, `<<: ~`), an alias of a scalar, or a
//!   list holding a scalar, a null or a nested list is [`Error::BadMerge`].
//!   This is [`Rules::strict_merge`]: the library alone would merge a null as
//!   nothing and flatten a nested list, so the pre-pass refuses what it would
//!   not.
//!
//! Aliases are expanded in every profile. Any number of aliases may name the
//! same anchor (three anchors merged into three hundred services read); the
//! library's alias/anchor ratio heuristic is off. What bounds an expansion is
//! the library's alias replay limits, at their defaults: at most a million
//! replayed events in a read and a replay nesting depth of 64, so an alias
//! bomb (each anchor a list of aliases of the one before) is refused. A read
//! takes at most 250,000 nodes; the other size budgets stay at the library's
//! defaults, except [`Profile::Config`]'s tighter node, event and depth
//! limits. A loader that refuses any anchor or alias does so with a check a
//! read does not run: [`crate::yaml_guard`]'s lexical one for the node policy
//! and the other configuration files (a comment holding `*name` is refused
//! there), or [`scan::anchor_or_alias`], by parser events, for compose files.
//!
//! ## Documents and encoding
//!
//! More than one document is refused. An empty document (nothing, whitespace,
//! comments, a bare `---`, or a lone `...`) is [`Error::Empty`] through
//! [`from_str`], `None` through [`from_str_opt`] and [`Value::Null`] through
//! [`value`]. A leading byte order mark is skipped by the layer; a loader
//! that must refuse one (the node policy) checks for it first. A byte order
//! mark inside the document is refused. Input must be UTF-8
//! ([`Error::Encoding`]).
//!
//! ## Numbers and scalars
//!
//! An untyped integer is decimal, `0x`, `0o` or `0b`. An untyped decimal
//! with a leading zero (`0644`) or an underscore (`1_000`) is a string, and
//! so are an upper-case radix prefix (`0X1F`), the YAML 1.1 words (`yes`, `on`, `y`) and dotted or colon forms
//! (`10.0.0.1`, `1:30`). A plain integer past the 64-bit range is refused
//! by [`value`] and [`value_merged`] ([`Error::IntOutOfRange`]), not read
//! as a float. A typed read refuses one in an integer field, tolerates one
//! under a key it does not read, and hands it to an untyped field as a
//! float. A float literal past `f64` (`1e400`) is `.inf`.
//!
//! A raw NEL (U+0085), U+2028 or U+2029 anywhere in the text, a comment
//! included, is refused when the text is read as a compose file: a
//! [`Profile::Document`] or [`Profile::DocumentMerged`] read
//! ([`Error::LineSeparator`], [`Rules::line_separators`]), for every caller.
//! This reader takes them for characters (YAML 1.2), compose's YAML 1.1
//! parser for line breaks, so the two would read different keys from one
//! text (`image: x # c<U+2028>env_file: ...` hides a key from this reader).
//! Written as an escape in a double-quoted scalar (`"\u2028"`, `"\N"`) each
//! reads as the character, and the writer escapes them, so its output reads
//! back. A [`Profile::Config`] or [`Profile::Generic`] read (node policy,
//! `server.yaml`, a YAML file that is not a compose file) keeps a raw one as
//! a character. A raw C0 control character or DEL is refused. A `|` block that
//! ends the text without a line break ends with one in the value (`"x\n"`).
//! `!!binary` is read as its text.
//!
//! # Writer output
//!
//! [`to_string`] (see [Writing](self#writing)) leaves a string plain unless a
//! reader could take it for another type or YAML syntax would need it quoted;
//! then it is double-quoted (`"0644"`, `"on"`, `"1:30"`, `"a: b"`, `" lead"`),
//! and a mapping key the same way (`"y": x`, `"inf": .inf`). A float outside
//! the plain range is in exponent form (`1.0e+16`), where [`Number`]'s
//! `Display` is `1e16`. A value this layer read, written and read back is the
//! same value. A [`Value`] built by hand need not be writable: a mapping
//! holding both the key `"true"` and the key `true` writes two keys a read
//! takes for duplicates.
//!
//! The YAML library is pinned to an exact version in the workspace manifest:
//! its option defaults decide much of the above, so an upgrade is re-checked
//! against this module's tests.

mod de;
mod error;
mod mapping;
mod number;
mod respell;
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
    /// A YAML file compose does not read: as [`Profile::Document`], with a
    /// raw NEL, U+2028 or U+2029 read as a character rather than refused.
    Generic,
}

/// The nodes a read of any other profile than [`Profile::Config`] takes at
/// most (the library's own default is four times that).
const MAX_NODES: usize = 250_000;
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
            // No comment is captured, so none is buffered and no run of them
            // can hit the parser's buffered-comment cap (`too many buffered
            // comments`). Comments are still read as syntax.
            emit_comments: false,
            // One-line messages: no source snippet is ever rendered.
            with_snippet: false,
            duplicate_keys: DuplicateKeyPolicy::Error,
            // YAML 1.2 booleans only.
            strict_booleans: true,
            // `0644`, `1_000` and `0X1F` stay strings when untyped. A number
            // spelled one of the last two ways where one is wanted is
            // refused, and respelled by [`parse`].
            allow_numeric_underscores: false,
            lowercase_radix_prefixes_only: true,
            leading_zero_numbers_as_strings: true,
            // A typed number or boolean reads `"1000"` and `'true'`.
            coerce_quoted_scalars: true,
            // A tag on a field name is ignored like any other tag.
            reject_tagged_field_names: false,
            legacy_octal_numbers: false,
            // `.inf`/`.nan` into an untyped value are floats.
            non_finite_float_policy: NonFiniteFloatPolicy::PassThrough,
            // `!!binary` is read as its text.
            ignore_binary_tag_for_string: true,
            // Tags are ignored, not refused (see the module docs, "Tags").
            reject_unsupported_tags: false,
            no_schema: false,
            merge_keys: MergeKeyPolicy::AsOrdinary,
            // Many aliases of few anchors is how a compose file shares a
            // block (`<<: *defaults` on every service): the library's
            // alias/anchor ratio heuristic is off. The replay limits
            // (`alias_limits`, defaults) bound an alias expansion instead.
            budget: serde_saphyr::budget! {
                max_nodes: MAX_NODES,
                enforce_alias_anchor_ratio: false,
            },
        };
        match self {
            Profile::Config => {
                options.merge_keys = MergeKeyPolicy::Error;
                options.budget = serde_saphyr::budget! {
                    max_nodes: CONFIG_MAX_NODES,
                    max_events: CONFIG_MAX_EVENTS,
                    max_depth: MAX_DEPTH,
                    enforce_alias_anchor_ratio: false,
                };
            }
            Profile::Document | Profile::Generic => {}
            Profile::DocumentMerged => options.merge_keys = MergeKeyPolicy::Merge,
        }
        options
    }

    /// The pre-pass rules every read of this profile applies.
    fn rules(self) -> Rules<'static> {
        Rules {
            // The library merges a null as nothing; a null merge is refused.
            strict_merge: self == Profile::DocumentMerged,
            // Compose's own parser breaks a line at these; this one would not.
            // Only a compose read refuses them.
            line_separators: matches!(self, Profile::Document | Profile::DocumentMerged),
            timestamps: true,
            ..Rules::default()
        }
    }
}

/// The bytes [`parse`] reads in all, over its repeated reads of one text.
const MAX_REREAD_BYTES: usize = 16 * 1024 * 1024;

/// Read `text` as a `T`, taking `1_000` and `0X1F` for strings where the
/// target is untyped and for numbers where it is a number.
///
/// The library has one switch for the whole document, so it stays off, and
/// where a number is refused for its spelling that one scalar is respelled
/// ([`respell::number`]) and the text read again: how one scalar is read
/// never changes another. The repeats are bounded by [`MAX_REREAD_BYTES`];
/// past that the refusal stands.
fn parse<T: DeserializeOwned>(
    text: &str,
    profile: Profile,
    wide_ints: WideInts,
) -> Result<T, Error> {
    use serde_saphyr::Error as Lib;

    let options = profile.options();
    let mut text = std::borrow::Cow::Borrowed(text);
    let mut read = 0usize;
    loop {
        let result = match wide_ints {
            WideInts::AsRead => serde_saphyr::from_str_with_options(&text, options.clone()),
            WideInts::AsFloats => {
                serde_saphyr::with_deserializer_from_str_with_options(&text, options.clone(), |d| {
                    T::deserialize(de::Narrow(d))
                })
            }
        };
        let refused = match result {
            Ok(value) => return Ok(value),
            Err(e) => e,
        };
        read = read.saturating_add(text.len());
        let at = match refused.original_error() {
            Lib::NumericUnderscoresDisabled { location }
            | Lib::UppercaseRadixPrefixDisabled { location } => location.span().byte_offset(),
            _ => None,
        };
        let respelled = at
            .filter(|_| read < MAX_REREAD_BYTES)
            .and_then(|at| respell::number(&text, usize::try_from(at).ok()?));
        match respelled {
            Some(new) => text = std::borrow::Cow::Owned(new),
            None => return Err(Error::parse(refused)),
        }
    }
}

/// How [`parse`] hands an integer past the 64-bit range to its target.
#[derive(Clone, Copy)]
enum WideInts {
    /// As the library reads it: a 128-bit integer.
    AsRead,
    /// As a float where the target takes any value.
    AsFloats,
}

/// [`parse`] for a target other than a [`Value`], after the pre-pass: a null
/// whose tag is ignored is a plain null, and an integer past the 64-bit range
/// is a float to a target that takes any value (serde's buffer for `flatten`
/// and `untagged` holds no 128-bit integer, so one under a key nobody reads
/// would refuse the whole document).
fn parse_typed<T: DeserializeOwned>(
    text: &str,
    profile: Profile,
    summary: Summary,
) -> Result<T, Error> {
    let wide_ints = if summary.wide_int {
        WideInts::AsFloats
    } else {
        WideInts::AsRead
    };
    if summary.tagged_null {
        parse(&respell::tagged_nulls(text), profile, wide_ints)
    } else {
        parse(text, profile, wide_ints)
    }
}

/// The pre-pass of every read. The library takes a key with a local tag and
/// its untagged twin for two keys, and a typed map would then keep the last
/// value, so a text with such a key is checked here for a repeated one.
fn check(text: &str, rules: &Rules<'_>) -> Result<Summary, Error> {
    let summary = scan::check(text, rules)?;
    if summary.tagged_key
        && let Some(key) = scan::repeated_key(text)
    {
        return Err(Error::Data(format!(
            "duplicate mapping key `{key}` is not allowed here"
        )));
    }
    Ok(summary)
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
    let summary = check(text, &rules.union(profile.rules()))?;
    if !summary.has_content {
        return Err(Error::Empty);
    }
    parse_typed(text, profile, summary)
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
    let summary = check(text, &rules.union(profile.rules()))?;
    if !summary.has_content {
        return Ok(None);
    }
    parse_typed(text, profile, summary)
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
    let summary = check(text, &rules.union(profile.rules()))?;
    if !summary.has_content {
        return Ok(Value::Null);
    }
    parse(text, profile, WideInts::AsRead)
}

/// A document as written ([`Profile::Document`]) into a [`Value`]: the read
/// of a compose file. A text compose does not read goes through
/// [`parse_value`] with [`Profile::Generic`] or [`Profile::Config`].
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
