//! Writing YAML: `Serialize` for the document model, and the one set of
//! serializer options [`super::to_string`] uses.

use serde::ser::{Serialize, Serializer};

use super::{Error, Mapping, Number, Value};

impl Serialize for Value {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Value::Null => s.serialize_unit(),
            Value::Bool(b) => s.serialize_bool(*b),
            Value::Number(n) => n.serialize(s),
            Value::String(v) => s.serialize_str(v),
            Value::Sequence(v) => s.collect_seq(v),
            Value::Mapping(m) => m.serialize(s),
        }
    }
}

impl Serialize for Mapping {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.iter())
    }
}

impl Serialize for Number {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.serialize_into(s)
    }
}

/// The serializer options: block style with two-space steps, a sequence
/// under a key not indented (`key:\n- a`), no `---`, `{}`/`[]` for empty
/// collections, `|`/`|-` for multi-line strings, and no folding of long
/// strings (the fold threshold is never reached). Strings that a YAML 1.1 or
/// 1.2 reader would take for another type (`"on"`, `"0644"`, `"null"`) are
/// quoted.
fn options() -> serde_saphyr::SerializerOptions {
    serde_saphyr::ser_options! {
        indent_step: 2,
        compact_list_indent: true,
        prefer_block_scalars: true,
        // A single-line string is folded only past this many characters.
        folded_wrap_chars: usize::MAX,
        quote_all: false,
        tagged_enums: false,
        // Quote YAML 1.1 spellings too (`on`, `yes`, `1:30`): the file may be
        // read by a YAML 1.1 reader. This also leaves out `%YAML 1.2`.
        yaml_12: false,
        anchor_generator: None,
    }
}

/// `value` as a YAML document (the layout is in the module docs, "Writing").
/// The text ends with a newline.
pub fn to_string<T: Serialize>(value: &T) -> Result<String, Error> {
    serde_saphyr::to_string_with_options(value, options()).map_err(Error::emit)
}
