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
//! another) is accepted as a key and read as the tool that replaced it, with
//! a startup warning; a parameter the former tool named otherwise is renamed
//! too ([`crate::ops::PARAM_ALIASES`]). Several overrides that land on one
//! tool or parameter are applied in turn, the one under the current name
//! first.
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
    Parse(#[source] serde_yaml_ng::Error),
    /// An entry has no text, or an `append`/`replace` that is empty.
    #[error("{entry}: text must not be empty")]
    Empty { entry: String },
    /// An entry sets neither `replace` nor `append`.
    #[error("{entry}: set `replace`, `append` or both")]
    NoEdit { entry: String },
    /// `tools` or `params` names a tool the server does not register.
    #[error("{section}: unknown tool `{tool}`")]
    UnknownTool { section: &'static str, tool: String },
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
    #[serde(default)]
    tools: BTreeMap<String, Text>,
    #[serde(default)]
    params: BTreeMap<String, BTreeMap<String, Text>>,
}

/// The overrides in force, keyed by current tool and parameter names. A key
/// the file gives under a former tool name ([`crate::ops::TOOL_ALIASES`], and
/// for a parameter [`crate::ops::PARAM_ALIASES`]) is read as the current
/// name; when that leaves one tool or parameter with several overrides, they
/// are applied in turn: the one under the current name first, then those
/// under former names in the alias table's order.
/// [`Descriptions::default`] overrides nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Descriptions {
    instructions: Option<Text>,
    tools: BTreeMap<String, Vec<Text>>,
    params: BTreeMap<String, BTreeMap<String, Vec<Text>>>,
}

const INSTRUCTIONS_SEP: &str = "\n\n";
const DESCRIPTION_SEP: &str = " ";

/// `shipped` with each of `texts` applied in turn.
fn apply_all(texts: &[Text], shipped: Option<&str>) -> String {
    let mut out = shipped.map(str::to_string);
    for t in texts {
        out = Some(t.apply(out.as_deref(), DESCRIPTION_SEP));
    }
    out.unwrap_or_default()
}

/// The keys of `map` in the order their overrides apply: those that are
/// current names (in key order), then former names in alias-table order.
fn alias_order<V>(map: &BTreeMap<String, V>) -> Vec<&String> {
    let current = map
        .keys()
        .filter(|k| crate::ops::current_tool_name(k) == k.as_str());
    let former = crate::ops::TOOL_ALIASES
        .iter()
        .filter_map(|(old, _, _)| map.get_key_value(*old).map(|(k, _)| k));
    current.chain(former).collect()
}

impl RawDescriptions {
    fn check(&self) -> Result<(), DescriptionsError> {
        if let Some(t) = &self.instructions {
            t.check("instructions")?;
        }
        for (tool, t) in &self.tools {
            t.check(&format!("tools.{tool}"))?;
        }
        for (tool, params) in &self.params {
            for (param, t) in params {
                t.check(&format!("params.{tool}.{param}"))?;
            }
        }
        Ok(())
    }

    /// Key every override by the current tool and parameter name.
    fn into_current(self) -> Descriptions {
        let mut tools: BTreeMap<String, Vec<Text>> = BTreeMap::new();
        for key in alias_order(&self.tools) {
            let current = crate::ops::current_tool_name(key);
            if current != key {
                tracing::warn!(
                    former = %key, current,
                    "descriptions file: tools.{key} names a former tool; applied to {current}"
                );
            }
            tools
                .entry(current.to_string())
                .or_default()
                .push(self.tools[key].clone());
        }
        let mut params: BTreeMap<String, BTreeMap<String, Vec<Text>>> = BTreeMap::new();
        for key in alias_order(&self.params) {
            let current = crate::ops::current_tool_name(key);
            if current != key {
                tracing::warn!(
                    former = %key, current,
                    "descriptions file: params.{key} names a former tool; applied to {current}"
                );
            }
            let into = params.entry(current.to_string()).or_default();
            for (param, t) in &self.params[key] {
                into.entry(crate::ops::current_param_name(key, param).to_string())
                    .or_default()
                    .push(t.clone());
            }
        }
        Descriptions {
            instructions: self.instructions,
            tools,
            params,
        }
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
        // An empty document is "no overrides", not a parse error.
        if text.trim().is_empty() {
            return Ok(Self::default());
        }
        let parsed: RawDescriptions =
            serde_yaml_ng::from_str(text).map_err(DescriptionsError::Parse)?;
        parsed.check()?;
        Ok(parsed.into_current())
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
            + self.tools.values().map(Vec::len).sum::<usize>()
            + self
                .params
                .values()
                .flat_map(BTreeMap::values)
                .map(Vec::len)
                .sum::<usize>()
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
        if let Some(texts) = self.tools.get(tool.name.as_ref()) {
            let text = apply_all(texts, tool.description.as_deref());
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
        for (param, texts) in params {
            let Some(prop) = props.get_mut(param).and_then(|p| p.as_object_mut()) else {
                continue;
            };
            let shipped = prop.get("description").and_then(|d| d.as_str());
            let text = apply_all(texts, shipped);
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

    /// A file written for the former tools keeps loading: each former name
    /// is read as the tool that replaced it (and a renamed parameter as its
    /// new name), and the overrides that meet on one tool apply in turn,
    /// the current name's first.
    #[test]
    fn former_tool_names_are_read_as_the_current_tool() {
        let d = parse(
            "tools:\n  homelab_changelog_show: {append: \"Show note.\"}\n  \
             homelab_changelog_list: {append: \"List note.\"}\n  \
             homelab_docker_df: \"Replaced.\"\n\
             params:\n  homelab_changelog_show:\n    file: \"Entry slug.\"\n",
        );
        assert_eq!(d.len(), 4);
        let schema = json!({
            "type": "object",
            "properties": {"id": {"type": "string", "description": "Shipped id."}}
        });
        let serde_json::Value::Object(schema) = schema else {
            unreachable!()
        };
        let mut list =
            rmcp::model::Tool::new("homelab_changelog_list", "Shipped.", Arc::new(schema));
        d.validate(std::slice::from_ref(&list))
            .expect_err("homelab_docker_usage is not in this tool list");
        let usage = tool("homelab_docker_usage", "Shipped.");
        d.validate(&[list.clone(), usage.clone()])
            .expect("former names validate against the current tools");
        d.apply_tool(&mut list);
        assert_eq!(
            list.description.as_deref(),
            Some("Shipped. List note. Show note.")
        );
        assert_eq!(
            prop_description(&list, "id").as_deref(),
            Some("Entry slug.")
        );
        let mut usage = usage;
        d.apply_tool(&mut usage);
        assert_eq!(usage.description.as_deref(), Some("Replaced."));
    }

    #[test]
    fn a_nested_parameter_is_not_a_top_level_property() {
        let tools = [tool("t", "Desc.")];
        let err = parse("params:\n  t:\n    \"node.inner\": \"x\"\n")
            .validate(&tools)
            .expect_err("only top-level properties are addressable");
        assert!(matches!(err, DescriptionsError::UnknownParam { .. }));
    }
}
