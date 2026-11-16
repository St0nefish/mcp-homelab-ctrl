//! Per-deployment overrides of the server instructions and of the tool and
//! parameter descriptions the server advertises.
//!
//! The shipped text is the default. `HOMELAB_MCP_DESCRIPTIONS_FILE` names a
//! YAML file that replaces or extends it, so wording can be tuned for a
//! deployment without a release. The file is read once at startup; a change
//! takes effect on restart.
//!
//! ```yaml
//! instructions: |             # replaces the shipped server instructions
//!   Full replacement text.
//! tools:
//!   homelab_which:            # a plain string replaces the description
//!     "Replacement description."
//!   homelab_logs:
//!     append: "Site note."    # appended after the shipped description
//! params:
//!   homelab_logs:
//!     node: "Replacement parameter description."
//! ```
//!
//! An entry is a string (replace) or a map with `replace` and/or `append`
//! (replace first, then append). Appended text is separated from what it
//! follows by a blank line in the instructions and by a space in a
//! description. Empty text is rejected.
//!
//! Every key is checked against the tools the server registers
//! ([`Descriptions::validate`]): an unknown tool, or a parameter that is not
//! a top-level property of the tool's input schema, is an error, so an
//! override cannot silently stop applying after a rename.
//!
//! A former tool name ([`crate::ops::TOOL_ALIASES`]: a tool merged into
//! another) is refused too, with an error naming the tool that replaced it.
//!
//! Overrides change only text. Which tools a principal sees and the approval
//! flags advertised to it are decided elsewhere and are untouched.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::Deserialize;

/// Error loading, parsing or validating a [`Descriptions`] file.
#[derive(Debug, thiserror::Error)]
pub enum DescriptionsError {
    /// The file could not be read.
    #[error("failed to read descriptions file {}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// The file is not valid YAML of the expected shape.
    #[error("failed to parse descriptions file")]
    Parse(#[source] hlctrl_priv::yaml::Error),
    /// An entry has no text, or an `append`/`replace` that is empty.
    #[error("{entry}: text must not be empty")]
    Empty { entry: String },
    /// An entry sets neither `replace` nor `append`.
    #[error("{entry}: set `replace`, `append` or both")]
    NoEdit { entry: String },
    /// `tools` or `params` names a tool the server does not register.
    #[error("{section}: unknown tool `{tool}`")]
    UnknownTool { section: &'static str, tool: String },
    /// `tools` or `params` names a former tool
    /// ([`crate::ops::TOOL_ALIASES`]): its overrides go under the tool that
    /// replaced it, and its parameters under that tool's names.
    #[error("{section}.{former}: `{former}` is now `{current}`; key the override by `{current}`")]
    FormerTool {
        section: &'static str,
        former: String,
        current: &'static str,
    },
    /// `params` names a parameter that is not a top-level property of the
    /// tool's input schema.
    #[error("params.{tool}: `{param}` is not a top-level parameter of the tool")]
    UnknownParam { tool: String, param: String },
}

/// One override: the replacement and/or the addition.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
enum Text {
    /// Replace the shipped text.
    Replace(String),
    /// Replace and/or extend it.
    Edit(TextEdit),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct TextEdit {
    #[serde(default)]
    replace: Option<String>,
    #[serde(default)]
    append: Option<String>,
}

impl Text {
    fn check(&self, entry: &str) -> Result<(), DescriptionsError> {
        let empty = |s: &str| s.trim().is_empty();
        match self {
            Text::Replace(s) if empty(s) => Err(DescriptionsError::Empty {
                entry: entry.to_string(),
            }),
            Text::Replace(_) => Ok(()),
            Text::Edit(e) => {
                if e.replace.is_none() && e.append.is_none() {
                    return Err(DescriptionsError::NoEdit {
                        entry: entry.to_string(),
                    });
                }
                if e.replace.as_deref().is_some_and(empty) || e.append.as_deref().is_some_and(empty)
                {
                    return Err(DescriptionsError::Empty {
                        entry: entry.to_string(),
                    });
                }
                Ok(())
            }
        }
    }

    /// `shipped` with this override applied; `sep` joins appended text.
    fn apply(&self, shipped: Option<&str>, sep: &str) -> String {
        let (replace, append) = match self {
            Text::Replace(s) => (Some(s.as_str()), None),
            Text::Edit(e) => (e.replace.as_deref(), e.append.as_deref()),
        };
        let base = replace.or(shipped).unwrap_or("");
        match append {
            Some(extra) if base.is_empty() => extra.to_string(),
            Some(extra) => format!("{base}{sep}{extra}"),
            None => base.to_string(),
        }
    }
}

/// The file as written: tools and parameters keyed as the file names them.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDescriptions {
    #[serde(default)]
    instructions: Option<Text>,
    // A null map is no overrides (`hlctrl_priv::yaml::null_default`).
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    tools: BTreeMap<String, Text>,
    #[serde(default, deserialize_with = "hlctrl_priv::yaml::null_default")]
    params: BTreeMap<String, BTreeMap<String, Text>>,
}

/// The overrides in force. [`Descriptions::default`] overrides nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Descriptions {
    instructions: Option<Text>,
    tools: BTreeMap<String, Text>,
    params: BTreeMap<String, BTreeMap<String, Text>>,
}

const INSTRUCTIONS_SEP: &str = "\n\n";
const DESCRIPTION_SEP: &str = " ";

/// The error for a key that names former tool `key`, if it is one.
fn former_tool(section: &'static str, key: &str) -> Result<(), DescriptionsError> {
    match crate::ops::TOOL_ALIASES.iter().find(|a| a.former == key) {
        Some(a) => Err(DescriptionsError::FormerTool {
            section,
            former: key.to_string(),
            current: a.current,
        }),
        None => Ok(()),
    }
}

impl RawDescriptions {
    fn check(&self) -> Result<(), DescriptionsError> {
        if let Some(t) = &self.instructions {
            t.check("instructions")?;
        }
        for (tool, t) in &self.tools {
            former_tool("tools", tool)?;
            t.check(&format!("tools.{tool}"))?;
        }
        for (tool, params) in &self.params {
            former_tool("params", tool)?;
            for (param, t) in params {
                t.check(&format!("params.{tool}.{param}"))?;
            }
        }
        Ok(())
    }
}

impl Descriptions {
    /// Load the file at `path`, or no overrides when `path` is `None`.
    pub fn load(path: Option<&Path>) -> Result<Self, DescriptionsError> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let text = std::fs::read_to_string(path).map_err(|source| DescriptionsError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_yaml(&text)
    }

    /// Parse a descriptions file from a YAML string.
    pub fn from_yaml(text: &str) -> Result<Self, DescriptionsError> {
        // An empty document (nothing, comments, a bare `---`) is "no
        // overrides", not a parse error; a null one is not a mapping.
        let parsed: RawDescriptions =
            match hlctrl_priv::yaml::from_str(text, hlctrl_priv::yaml::Profile::Config) {
                Ok(parsed) => parsed,
                Err(hlctrl_priv::yaml::Error::Empty) => return Ok(Self::default()),
                Err(e) => return Err(DescriptionsError::Parse(e)),
            };
        parsed.check()?;
        Ok(Self {
            instructions: parsed.instructions,
            tools: parsed.tools,
            params: parsed.params,
        })
    }

    /// Check every key against the registered `tools`: each tool must exist
    /// and each parameter must be a top-level property of its input schema.
    pub fn validate(&self, tools: &[rmcp::model::Tool]) -> Result<(), DescriptionsError> {
        let find = |name: &str| tools.iter().find(|t| t.name == name);
        if let Some(tool) = self.tools.keys().find(|n| find(n).is_none()) {
            return Err(DescriptionsError::UnknownTool {
                section: "tools",
                tool: tool.clone(),
            });
        }
        for (name, params) in &self.params {
            let Some(tool) = find(name) else {
                return Err(DescriptionsError::UnknownTool {
                    section: "params",
                    tool: name.clone(),
                });
            };
            let props = tool
                .input_schema
                .get("properties")
                .and_then(serde_json::Value::as_object);
            for param in params.keys() {
                if !props.is_some_and(|p| p.contains_key(param)) {
                    return Err(DescriptionsError::UnknownParam {
                        tool: name.clone(),
                        param: param.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    /// How many texts are overridden (instructions, tools and parameters).
    pub fn len(&self) -> usize {
        usize::from(self.instructions.is_some())
            + self.tools.len()
            + self.params.values().map(BTreeMap::len).sum::<usize>()
    }

    /// Whether nothing is overridden.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The server instructions: `shipped` with the override applied.
    pub fn instructions(&self, shipped: &str) -> String {
        match &self.instructions {
            Some(t) => t.apply(Some(shipped), INSTRUCTIONS_SEP),
            None => shipped.to_string(),
        }
    }

    /// Apply the tool and parameter overrides to `tool`.
    ///
    /// Only the description and the parameter descriptions in the input
    /// schema change. A parameter the schema does not have is left alone; the
    /// startup [`Self::validate`] has already refused such a key.
    pub fn apply_tool(&self, tool: &mut rmcp::model::Tool) {
        if let Some(t) = self.tools.get(tool.name.as_ref()) {
            let text = t.apply(tool.description.as_deref(), DESCRIPTION_SEP);
            tool.description = Some(text.into());
        }
        let Some(params) = self.params.get(tool.name.as_ref()) else {
            return;
        };
        let schema = Arc::make_mut(&mut tool.input_schema);
        let Some(props) = schema
            .get_mut("properties")
            .and_then(serde_json::Value::as_object_mut)
        else {
            return;
        };
        for (param, t) in params {
            let Some(prop) = props.get_mut(param).and_then(|p| p.as_object_mut()) else {
                continue;
            };
            let shipped = prop.get("description").and_then(|d| d.as_str());
            let text = t.apply(shipped, DESCRIPTION_SEP);
            prop.insert("description".into(), text.into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tool(name: &'static str, description: &'static str) -> rmcp::model::Tool {
        let schema = json!({
            "type": "object",
            "properties": {
                "node": {"type": "string", "description": "Shipped node text."},
                "since": {"type": "string"}
            }
        });
        let serde_json::Value::Object(schema) = schema else {
            unreachable!()
        };
        rmcp::model::Tool::new(name, description, Arc::new(schema))
    }

    fn parse(y: &str) -> Descriptions {
        Descriptions::from_yaml(y).expect("valid descriptions file")
    }

    fn prop_description(t: &rmcp::model::Tool, param: &str) -> Option<String> {
        t.input_schema["properties"][param]
            .get("description")
            .and_then(|d| d.as_str())
            .map(str::to_string)
    }

    #[test]
    fn no_file_or_empty_file_overrides_nothing() {
        assert!(Descriptions::load(None).unwrap().is_empty());
        assert!(Descriptions::from_yaml("").unwrap().is_empty());
        assert!(Descriptions::from_yaml("  \n").unwrap().is_empty());
        assert!(Descriptions::from_yaml("tools: {}\n").unwrap().is_empty());
    }

    #[test]
    fn missing_file_is_an_io_error_naming_the_path() {
        let err = Descriptions::load(Some(Path::new("/nonexistent/hlctrl-descriptions.yaml")))
            .expect_err("missing file must error");
        assert!(matches!(err, DescriptionsError::Io { .. }));
        assert!(
            err.to_string()
                .contains("/nonexistent/hlctrl-descriptions.yaml")
        );
    }

    #[test]
    fn string_replaces_and_map_appends() {
        let d = parse(
            "instructions: \"All new.\"\n\
             tools:\n  t_replace: \"New.\"\n  t_append: {append: \"Extra.\"}\n  t_both: {replace: \"R.\", append: \"A.\"}\n",
        );
        assert_eq!(d.instructions("shipped"), "All new.");
        let mut a = tool("t_replace", "Old.");
        d.apply_tool(&mut a);
        assert_eq!(a.description.as_deref(), Some("New."));
        let mut b = tool("t_append", "Old.");
        d.apply_tool(&mut b);
        assert_eq!(b.description.as_deref(), Some("Old. Extra."));
        let mut c = tool("t_both", "Old.");
        d.apply_tool(&mut c);
        assert_eq!(c.description.as_deref(), Some("R. A."));
        assert_eq!(d.len(), 4);
    }

    #[test]
    fn instructions_append_is_a_blank_line_apart() {
        let d = parse("instructions: {append: \"Site note.\"}\n");
        assert_eq!(d.instructions("Shipped."), "Shipped.\n\nSite note.");
    }

    #[test]
    fn no_instructions_override_is_the_shipped_text() {
        assert_eq!(Descriptions::default().instructions("Shipped."), "Shipped.");
    }

    #[test]
    fn param_description_replaces_or_appends_in_the_schema_only() {
        let d = parse("params:\n  t:\n    node: \"New node.\"\n    since: {append: \"Added.\"}\n");
        let mut t = tool("t", "Desc.");
        d.apply_tool(&mut t);
        assert_eq!(t.description.as_deref(), Some("Desc."));
        assert_eq!(prop_description(&t, "node").as_deref(), Some("New node."));
        // A parameter with no shipped description gets just the appended text.
        assert_eq!(prop_description(&t, "since").as_deref(), Some("Added."));
    }

    #[test]
    fn untouched_tools_are_unchanged() {
        let d = parse("tools:\n  other: \"x\"\n");
        let mut t = tool("t", "Desc.");
        let before = t.clone();
        d.apply_tool(&mut t);
        assert_eq!(t, before);
    }

    #[test]
    fn empty_text_and_empty_edit_are_rejected() {
        for y in [
            "instructions: \"\"\n",
            "tools:\n  t: \"  \"\n",
            "tools:\n  t: {append: \"\"}\n",
            "params:\n  t:\n    node: \"\"\n",
        ] {
            assert!(
                matches!(
                    Descriptions::from_yaml(y),
                    Err(DescriptionsError::Empty { .. })
                ),
                "{y}"
            );
        }
        assert!(matches!(
            Descriptions::from_yaml("tools:\n  t: {}\n"),
            Err(DescriptionsError::NoEdit { .. })
        ));
    }

    #[test]
    fn unknown_keys_are_rejected() {
        for y in ["instruction: \"typo\"\n", "tools:\n  t: {prepend: \"x\"}\n"] {
            assert!(
                matches!(Descriptions::from_yaml(y), Err(DescriptionsError::Parse(_))),
                "{y}"
            );
        }
    }

    #[test]
    fn validate_refuses_unknown_tool_and_unknown_param() {
        let tools = [tool("t", "Desc.")];
        parse("tools:\n  t: \"x\"\nparams:\n  t:\n    node: \"y\"\n")
            .validate(&tools)
            .expect("known names validate");

        assert!(matches!(
            parse("tools:\n  nope: \"x\"\n").validate(&tools),
            Err(DescriptionsError::UnknownTool {
                section: "tools",
                ..
            })
        ));
        assert!(matches!(
            parse("params:\n  nope:\n    node: \"x\"\n").validate(&tools),
            Err(DescriptionsError::UnknownTool {
                section: "params",
                ..
            })
        ));
        assert!(matches!(
            parse("params:\n  t:\n    nope: \"x\"\n").validate(&tools),
            Err(DescriptionsError::UnknownParam { .. })
        ));
    }

    /// A former tool name is refused, under `tools` and `params`, with the
    /// tool that replaced it.
    #[test]
    fn former_tool_names_are_refused() {
        for (yaml, section) in [
            ("tools:\n  homelab_docker_df: \"Replaced.\"\n", "tools"),
            (
                "params:\n  homelab_changelog_show:\n    file: \"Entry slug.\"\n",
                "params",
            ),
        ] {
            let e = Descriptions::from_yaml(yaml).expect_err(yaml);
            assert!(
                matches!(&e, DescriptionsError::FormerTool { section: s, .. } if *s == section),
                "{e:?}"
            );
            assert!(e.to_string().contains("is now `homelab_"), "{e}");
        }
    }

    #[test]
    fn a_nested_parameter_is_not_a_top_level_property() {
        let tools = [tool("t", "Desc.")];
        let err = parse("params:\n  t:\n    \"node.inner\": \"x\"\n")
            .validate(&tools)
            .expect_err("only top-level properties are addressable");
        assert!(matches!(err, DescriptionsError::UnknownParam { .. }));
    }

    // Characterization of the YAML loading (issue #347): what `from_yaml`
    // accepts and refuses today, so a change of YAML parser keeps the same
    // behaviour. Parse errors are matched by serde's own substrings.

    fn parse_err(y: &str) -> String {
        match Descriptions::from_yaml(y) {
            Err(e @ DescriptionsError::Parse(_)) => {
                assert_eq!(e.to_string(), "failed to parse descriptions file");
                std::error::Error::source(&e)
                    .expect("a parse error has its cause")
                    .to_string()
            }
            other => panic!("{y:?}: expected a parse error, got {other:?}"),
        }
    }

    #[test]
    fn characterize_empty_documents_override_nothing() {
        for y in [
            "",
            "---\n",
            "# only a comment\n",
            "{}",
            "instructions:\n",
            "instructions: ~\n",
            "tools:\n",
        ] {
            assert!(Descriptions::from_yaml(y).unwrap().is_empty(), "{y:?}");
        }
        // characterized (serde-saphyr): an explicit null for a map is no
        // overrides, as for `instructions` (it was refused as a unit value)
        for y in ["tools: ~\n", "params: ~\n"] {
            assert!(Descriptions::from_yaml(y).unwrap().is_empty(), "{y:?}");
        }
        // a null document is refused, as a document that is not a mapping is
        // characterized (serde-saphyr): worded `expected mapping`
        for y in ["~\n", "[]\n", "3\n"] {
            assert!(parse_err(y).contains("expected mapping"), "{y:?}");
        }
    }

    #[test]
    fn characterize_unknown_fields_are_named() {
        for (y, name) in [("bogus: 1\n", "bogus"), ("instruction: x\n", "instruction")] {
            let e = parse_err(y);
            assert!(e.contains(&format!("unknown field `{name}`")), "{y:?}: {e}");
        }
    }

    #[test]
    fn characterize_an_untagged_entry_reports_no_detail() {
        // characterized: a bad entry is "data did not match any variant of
        // untagged enum Text", whatever was wrong with it.
        for y in [
            "tools: {t: {prepend: x}}\n",
            "tools: {t: {replace: x, bogus: 1}}\n",
            "tools: {t: ~}\n",
            "tools: {t: 5}\n",
            "tools: {t: true}\n",
            "params: {t: {p: ~}}\n",
            "instructions: 3\n",
            "instructions: {replace: 3}\n",
        ] {
            let e = parse_err(y);
            assert!(e.contains("did not match any variant"), "{y:?}: {e}");
        }
        // characterized (serde-saphyr): a repeated field is a duplicate key
        // with its position (it was the untagged enum's no-detail message)
        let e = parse_err("instructions: {replace: x, replace: y}\n");
        assert!(e.contains("duplicate mapping key `replace`"), "{e}");
        let e = parse_err("instructions: !foo x\n");
        assert!(e.contains("untagged"), "{e}");
    }

    #[test]
    fn characterize_a_param_map_must_be_a_map() {
        // characterized (serde-saphyr): worded `expected mapping`
        for y in ["params: {t: ~}\n", "params: {t: [a]}\n"] {
            assert!(parse_err(y).contains("expected mapping"), "{y:?}");
        }
    }

    #[test]
    fn characterize_a_null_edit_is_no_edit() {
        assert!(matches!(
            Descriptions::from_yaml("instructions: {replace: ~}\n"),
            Err(DescriptionsError::NoEdit { .. })
        ));
    }

    #[test]
    fn characterize_scalar_text_forms() {
        for (y, text) in [
            ("instructions: |\n  multi\n  line\n", "multi\nline\n"),
            ("instructions: >-\n  folded\n  text\n", "folded text"),
            ("instructions: 'it''s'\n", "it's"),
            ("instructions: \"tab\\there\"\n", "tab\there"),
            ("instructions: yes\n", "yes"),
            ("instructions: !!str 3\n", "3"),
            ("instructions: &a x\n", "x"),
            ("\u{feff}instructions: x\n", "x"),
            ("instructions: x\n...\n", "x"),
        ] {
            let d = Descriptions::from_yaml(y).unwrap_or_else(|e| panic!("{y:?}: {e}"));
            assert_eq!(d.instructions("S"), text, "{y:?}");
        }
        // characterized: a one-element sequence of text is read as that text.
        let d = Descriptions::from_yaml("instructions: [a]\n").unwrap();
        assert_eq!(d.instructions("S"), "a");
        let d = Descriptions::from_yaml("tools: {t: [a]}\n").unwrap();
        assert_eq!(d.len(), 1);
    }

    #[test]
    fn characterize_keys_repeats_and_documents() {
        // characterized (serde-saphyr): a repeated tool key is refused (it was
        // accepted, last wins); an int key is read as text.
        assert!(parse_err("tools: {t: x, t: y}\n").contains("duplicate"));
        assert_eq!(Descriptions::from_yaml("tools: {1: x}\n").unwrap().len(), 1);
        assert_eq!(
            Descriptions::from_yaml("tools: {t: {replace: x}, u: {append: y}}\n")
                .unwrap()
                .len(),
            2
        );
        // A second document is refused.
        let e = parse_err("instructions: x\n---\ntools: {}\n");
        assert!(!e.is_empty());
    }

    #[test]
    fn characterize_syntax_errors_are_parse_errors() {
        for y in [
            "instructions: [\n",
            "tools:\n\tt: x\n",
            "instructions: \"unterminated\n",
            "tools:\n  t: x: y\n",
            "tools: {t:}\n",
        ] {
            assert!(!parse_err(y).is_empty(), "{y:?}");
        }
    }
}
