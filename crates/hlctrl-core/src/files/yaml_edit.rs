//! A textual editor for block-style YAML: the line analysis and the
//! insert/replace/remove engine the compose edits share (`secret.wire`, the
//! traefik network edits).
//!
//! Every comment, blank line and formatting choice of a file stays as it
//! was: an edit is a list of [`Change`]s on the file's lines, applied by
//! [`render`]. The editor understands only block style; what it does not
//! handle anywhere in a file (several documents, tab indentation) is
//! refused by [`check_layout`], and a caller refuses flow style at the node
//! it edits ([`Form::Flow`]).
//!
//! The editor is not trusted on its own: a caller decides what to change
//! from the parsed file, then [`verify`] parses the result and requires it
//! to equal the parsed original with exactly the intended change, or
//! nothing is written.

use hlctrl_priv::yaml::Value;

use crate::line::strip_line_ending;

/// How a mapping key's value is written on its own line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// Nothing after the `:` (a comment aside): a block below, or null.
    Block,
    /// `{` or `[`.
    Flow,
    /// A plain or quoted scalar on the line, before any ` #` comment: its
    /// byte range in the line.
    Scalar(usize, usize),
    /// `|` or `>`.
    BlockScalar,
}

/// One `key: ...` line: the key as written (quotes removed) and its form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyLine<'a> {
    pub key: &'a str,
    pub form: Form,
}

/// The `key:` that starts `body` after `indent` spaces, if any.
pub fn key_line(body: &str, indent: usize) -> Option<KeyLine<'_>> {
    let rest = body.get(indent..)?;
    if rest.starts_with('-') && (rest.len() == 1 || rest[1..].starts_with(' ')) {
        return None;
    }
    let (key, after) = match rest.chars().next()? {
        q @ ('"' | '\'') => {
            let close = rest[1..].find(q)? + 1;
            let key = &rest[1..close];
            (key, rest.get(close + 1..)?.strip_prefix(':')?)
        }
        _ => {
            let colon = rest
                .char_indices()
                .find(|&(i, c)| c == ':' && rest[i + 1..].chars().next().is_none_or(|n| n == ' '))?
                .0;
            (&rest[..colon], &rest[colon + 1..])
        }
    };
    if key.is_empty() || key.contains(" #") {
        return None;
    }
    let value_start = body.len() - after.len();
    let lead = after.len() - after.trim_start_matches(' ').len();
    let v = &after[lead..];
    let form = if v.is_empty() || v.starts_with('#') {
        Form::Block
    } else if v.starts_with(['{', '[']) {
        Form::Flow
    } else if v.starts_with(['|', '>']) {
        Form::BlockScalar
    } else {
        let end = v.find(" #").unwrap_or(v.len());
        let end = v[..end].trim_end_matches(' ').len();
        Form::Scalar(value_start + lead, value_start + lead + end)
    };
    Some(KeyLine { key, form })
}

/// The file as lines, each with its line ending, and the analysis helpers.
#[derive(Debug, Clone)]
pub struct Doc<'a> {
    text: &'a str,
    raw: Vec<&'a str>,
    eol: &'static str,
}

impl<'a> Doc<'a> {
    pub fn new(text: &'a str) -> Self {
        Doc {
            text,
            raw: text.split_inclusive('\n').collect(),
            eol: if text.contains("\r\n") { "\r\n" } else { "\n" },
        }
    }

    /// The text the document was read from.
    pub fn text(&self) -> &'a str {
        self.text
    }

    /// The number of lines.
    pub fn len(&self) -> usize {
        self.raw.len()
    }

    pub fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    /// Line `i` without its line ending.
    pub fn body(&self, i: usize) -> &'a str {
        strip_line_ending(self.raw[i])
    }

    /// The leading spaces of line `i`.
    pub fn indent(&self, i: usize) -> usize {
        let b = self.body(i);
        b.len() - b.trim_start_matches(' ').len()
    }

    /// Blank or a comment: no content.
    pub fn noise(&self, i: usize) -> bool {
        let b = self.body(i).trim_start_matches(' ');
        b.is_empty() || b.starts_with('#')
    }

    /// The end (exclusive, just past its last content line) of the block of
    /// the key on line `start` at `indent`: the lines below it that are
    /// indented further, or at the same indent and a sequence item.
    pub fn block_end(&self, start: usize, indent: usize) -> usize {
        let mut end = start + 1;
        for i in start + 1..self.raw.len() {
            if self.noise(i) {
                continue;
            }
            let ind = self.indent(i);
            let item = self.body(i)[ind..].starts_with("- ") || &self.body(i)[ind..] == "-";
            if ind > indent || (ind == indent && item) {
                end = i + 1;
            } else {
                break;
            }
        }
        end
    }

    /// The first content line in `start + 1 .. end`.
    pub fn first_content(&self, start: usize, end: usize) -> Option<usize> {
        (start + 1..end).find(|&i| !self.noise(i))
    }

    /// The child keys of the block `start .. end`: their indent and lines.
    pub fn children(&self, start: usize, end: usize) -> Option<(usize, Vec<usize>)> {
        let first = self.first_content(start, end)?;
        let ind = self.indent(first);
        let lines = (first..end)
            .filter(|&i| !self.noise(i) && self.indent(i) == ind)
            .filter(|&i| key_line(self.body(i), ind).is_some())
            .collect();
        Some((ind, lines))
    }

    /// The top-level content lines (indent 0).
    pub fn top_level(&self) -> Vec<usize> {
        (0..self.raw.len())
            .filter(|&i| !self.noise(i) && self.indent(i) == 0)
            .collect()
    }

    /// Among `lines` (key lines at `indent`), the one whose key is `key`.
    pub fn find_key(&self, lines: &[usize], indent: usize, key: &str) -> Option<(usize, Form)> {
        lines.iter().find_map(|&i| {
            let k = key_line(self.body(i), indent)?;
            (k.key == key).then_some((i, k.form))
        })
    }

    /// The indent of the content of the block of the key on line `start`:
    /// that of its first content line, or `default` for an empty block.
    pub fn child_indent(&self, start: usize, default: usize) -> usize {
        let end = self.block_end(start, self.indent(start));
        self.first_content(start, end)
            .map_or(default, |f| self.indent(f))
    }

    /// Insert `lines` (without line endings) at the end of the block of the
    /// key on line `start`, just past its last content line. `order` sorts
    /// several insertions at one position ([`Change::order`]).
    pub fn append_to_block(&self, start: usize, lines: Vec<String>, order: u8) -> Change {
        Change::insert(self.block_end(start, self.indent(start)), lines, order)
    }

    /// Delete the key on line `start` and its block: the lines from the key
    /// line to [`Doc::block_end`], comments and blank lines inside the
    /// block included. A comment (or comments) directly above the key is
    /// kept; the warning says so, for the caller to report.
    pub fn remove_block(&self, start: usize) -> (Change, Option<String>) {
        let end = self.block_end(start, self.indent(start));
        self.remove_lines(start, end)
    }

    /// Delete the sequence item on line `start` (`- x`) and the lines
    /// deeper than its dash that continue it, but not the items after it at
    /// the same indent (which [`Doc::block_end`] counts as a key's block).
    /// A comment directly above it is kept, as [`Doc::remove_block`] keeps
    /// one.
    pub fn remove_item(&self, start: usize) -> (Change, Option<String>) {
        let indent = self.indent(start);
        let mut end = start + 1;
        for i in start + 1..self.raw.len() {
            if self.noise(i) {
                continue;
            }
            if self.indent(i) > indent {
                end = i + 1;
            } else {
                break;
            }
        }
        self.remove_lines(start, end)
    }

    fn remove_lines(&self, start: usize, end: usize) -> (Change, Option<String>) {
        let above = start
            .checked_sub(1)
            .is_some_and(|i| self.body(i).trim_start_matches(' ').starts_with('#'));
        let warning = above.then(|| {
            format!(
                "the comment above line {} was kept; remove it by hand if it described the \
                 removed key",
                start + 1
            )
        });
        (
            Change {
                at: start,
                remove: end - start,
                lines: Vec::new(),
                order: 0,
            },
            warning,
        )
    }
}

/// One change to the line list: `lines` inserted at line `at` in place of
/// the `remove` lines there (none for an insertion).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub at: usize,
    pub remove: usize,
    pub lines: Vec<String>,
    /// Among changes at one position, the order the inserted lines end up
    /// in (lower first).
    pub order: u8,
}

impl Change {
    /// `lines` inserted before line `at`.
    pub fn insert(at: usize, lines: Vec<String>, order: u8) -> Self {
        Change {
            at,
            remove: 0,
            lines,
            order,
        }
    }

    /// Line `at` replaced by `lines`.
    pub fn replace(at: usize, lines: Vec<String>, order: u8) -> Self {
        Change {
            at,
            remove: 1,
            lines,
            order,
        }
    }
}

/// `n` spaces.
pub fn spaces(n: usize) -> String {
    " ".repeat(n)
}

/// The lines of `doc` with `changes` applied, every line ending kept and a
/// line followed by inserted lines given one if it had none. Changes must
/// not overlap.
pub fn render(doc: &Doc<'_>, mut changes: Vec<Change>) -> String {
    let mut lines: Vec<String> = doc.raw.iter().map(|l| (*l).to_string()).collect();
    changes.sort_by(|a, b| b.at.cmp(&a.at).then(b.order.cmp(&a.order)));
    for c in changes {
        let new: Vec<String> = c.lines.into_iter().map(|l| l + doc.eol).collect();
        if c.remove == 0 && c.at > 0 && !lines[c.at - 1].ends_with('\n') {
            lines[c.at - 1].push_str(doc.eol);
        }
        lines.splice(c.at..c.at + c.remove, new);
    }
    lines.concat()
}

/// What the editor does not handle anywhere in a file: several documents
/// and tab indentation. The error is why, for the caller's "edit by hand"
/// refusal.
pub fn check_layout(doc: &Doc<'_>) -> std::result::Result<(), String> {
    let mut content = false;
    for i in 0..doc.raw.len() {
        let b = doc.body(i);
        let lead = &b[..b.len() - b.trim_start_matches([' ', '\t']).len()];
        if lead.contains('\t') {
            return Err(format!("line {} is indented with a tab", i + 1));
        }
        let marker = b == "---" || b.starts_with("--- ") || b == "...";
        if marker && (content || b == "...") {
            return Err("it holds several YAML documents".to_string());
        }
        if !doc.noise(i) && !marker {
            content = true;
        }
    }
    Ok(())
}

/// Why an edited text failed [`verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mismatch {
    /// It does not parse; the parser's message.
    Unparsable(String),
    /// It parses to something other than the expected value, holds an
    /// anchor or alias, or moved, dropped or added a tag.
    Differs,
}

/// The structural check of a text edit of `before`: `after` must parse to
/// exactly `expected` (the parsed original with the intended change made),
/// hold no anchor or alias (as the parser sees them, so a `*` or `&` in a
/// comment or scalar of `after` is no difference), and keep every tag where
/// it was.
///
/// The parsed value holds no tag (compose's `!reset` and `!override` are
/// dropped on read), so the tags are compared on the texts
/// ([`hlctrl_priv::yaml::scan::tag_sites`]): `after` adds none, and every
/// tag of `before` on a node `expected` still has is in `after` at the same
/// place. An edit that rewrites a tagged node's line is therefore refused.
pub fn verify(before: &str, after: &str, expected: &Value) -> std::result::Result<(), Mismatch> {
    let got: Value =
        hlctrl_priv::yaml::value(after).map_err(|e| Mismatch::Unparsable(e.to_string()))?;
    if &got != expected || hlctrl_priv::yaml::scan::anchor_or_alias(after).is_some() {
        return Err(Mismatch::Differs);
    }
    use std::collections::HashSet;
    let was: HashSet<_> = hlctrl_priv::yaml::scan::tag_sites(before)
        .into_iter()
        .collect();
    let now: HashSet<_> = hlctrl_priv::yaml::scan::tag_sites(after)
        .into_iter()
        .collect();
    let added = !now.is_subset(&was);
    let lost = was.difference(&now).any(|s| s.exists_in(expected));
    if added || lost {
        return Err(Mismatch::Differs);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn top_key(doc: &Doc<'_>, key: &str) -> usize {
        doc.find_key(&doc.top_level(), 0, key).unwrap().0
    }

    #[test]
    fn remove_block_deletes_the_key_and_its_block_keeping_what_follows() {
        let text = "networks:\n  a:\n    name: a\n\n    internal: true\n  b:\n    name: b\n# tail\nservices: {}\n";
        let doc = Doc::new(text);
        let (_, a) = doc.children(0, doc.block_end(0, 0)).unwrap();
        let a = a[0];
        let (change, warning) = doc.remove_block(a);
        assert_eq!(warning, None);
        assert_eq!(
            render(&doc, vec![change]),
            "networks:\n  b:\n    name: b\n# tail\nservices: {}\n"
        );
    }

    #[test]
    fn remove_block_keeps_the_comment_above_with_a_warning() {
        let text = "networks:\r\n  keep:\r\n    name: keep\r\n  # the old one\r\n  old:\r\n    name: old\r\nservices: {}\r\n";
        let doc = Doc::new(text);
        let (ind, lines) = doc.children(0, doc.block_end(0, 0)).unwrap();
        let (old, _) = doc.find_key(&lines, ind, "old").unwrap();
        let (change, warning) = doc.remove_block(old);
        assert!(warning.unwrap().contains("comment above line 5"));
        assert_eq!(
            render(&doc, vec![change]),
            "networks:\r\n  keep:\r\n    name: keep\r\n  # the old one\r\nservices: {}\r\n"
        );
    }

    #[test]
    fn remove_block_of_a_list_item_key_and_of_the_last_key() {
        let text = "services:\n  web:\n    networks:\n      - a\n      - b\n    image: x\n";
        let doc = Doc::new(text);
        let (change, _) = doc.remove_block(2);
        assert_eq!(
            render(&doc, vec![change]),
            "services:\n  web:\n    image: x\n"
        );
        let text = "a: 1\nb:\n  c: 2";
        let doc = Doc::new(text);
        let (change, _) = doc.remove_block(top_key(&doc, "b"));
        assert_eq!(render(&doc, vec![change]), "a: 1\n");
    }

    #[test]
    fn append_to_block_inserts_after_the_last_content_line_at_the_child_indent() {
        let text = "networks:\n    a:\n        name: a\n# tail\nservices:\n  web:\n    networks:\n    - a\n    image: x\n";
        let doc = Doc::new(text);
        let nets = top_key(&doc, "networks");
        let ind = doc.child_indent(nets, 2);
        assert_eq!(ind, 4);
        let decl = doc.append_to_block(
            nets,
            vec![
                format!("{}b:", spaces(ind)),
                format!("{}name: b", spaces(ind * 2)),
            ],
            0,
        );
        let svc_nets = 6;
        let item = doc.child_indent(svc_nets, 6);
        assert_eq!(item, 4, "a sequence at the key's indent");
        let attach = doc.append_to_block(svc_nets, vec![format!("{}- b", spaces(item))], 0);
        assert_eq!(
            render(&doc, vec![decl, attach]),
            "networks:\n    a:\n        name: a\n    b:\n        name: b\n# tail\nservices:\n  web:\n    networks:\n    - a\n    - b\n    image: x\n"
        );
    }

    #[test]
    fn append_to_an_empty_block_uses_the_default_indent_and_adds_a_line_ending() {
        let doc = Doc::new("networks:");
        assert_eq!(doc.child_indent(0, 2), 2);
        let c = doc.append_to_block(0, vec!["  a: {}".to_string()], 0);
        assert_eq!(render(&doc, vec![c]), "networks:\n  a: {}\n");
    }

    #[test]
    fn verify_wants_exactly_the_expected_value() {
        let expected: Value = hlctrl_priv::yaml::value("a: 1\n").unwrap();
        assert_eq!(verify("", "a: 1 # c\n", &expected), Ok(()));
        assert_eq!(verify("", "a: 2\n", &expected), Err(Mismatch::Differs));
        assert_eq!(verify("", "a: &x 1\n", &expected), Err(Mismatch::Differs));
        assert!(matches!(
            verify("", "a: [\n", &expected),
            Err(Mismatch::Unparsable(_))
        ));
    }

    /// The tag comparison is set-based and a tag's node is looked up by key,
    /// so a text with tens of thousands of tagged nodes verifies in
    /// milliseconds.
    #[test]
    fn verify_of_many_tagged_nodes_is_quick_and_still_exact() {
        const N: usize = 20_000;
        let mut before = String::from("m:\n");
        let mut untagged = String::from("m:\n");
        for i in 0..N {
            before.push_str(&format!("  k{i}: !reset [x]\n"));
            untagged.push_str(&format!("  k{i}: [x]\n"));
        }
        let expected = expect(&before);
        assert_eq!(verify(&before, &before, &expected), Ok(()));
        // every tag dropped from a node that is still there
        assert_eq!(
            verify(&before, &untagged, &expected),
            Err(Mismatch::Differs)
        );
        // one tag dropped, the last one
        let one = before.replacen(&format!("k{}: !reset", N - 1), &format!("k{}:", N - 1), 1);
        assert_eq!(verify(&before, &one, &expected), Err(Mismatch::Differs));
        // a tag added
        assert_eq!(
            verify(&untagged, &before, &expected),
            Err(Mismatch::Differs)
        );
    }

    fn expect(text: &str) -> Value {
        hlctrl_priv::yaml::value(text).unwrap()
    }

    #[test]
    fn verify_ignores_key_order_but_not_values() {
        let expected = expect("a: 1\nb:\n  c: x\n  d: [1, 2]\n");
        // characterized: mapping equality does not depend on key order, at any depth.
        assert_eq!(
            verify("", "b:\n  d: [1, 2]\n  c: x\na: 1\n", &expected),
            Ok(())
        );
        // A list's order does matter.
        assert_eq!(
            verify("", "a: 1\nb:\n  c: x\n  d: [2, 1]\n", &expected),
            Err(Mismatch::Differs)
        );
        assert_eq!(
            verify("", "a: 1\nb:\n  c: y\n  d: [1, 2]\n", &expected),
            Err(Mismatch::Differs)
        );
        assert_eq!(
            verify("", "a: 1\nb:\n  c: x\n", &expected),
            Err(Mismatch::Differs)
        );
        assert_eq!(
            verify("", "a: 1\nb:\n  c: x\n  d: [1, 2]\ne: 3\n", &expected),
            Err(Mismatch::Differs)
        );
    }

    #[test]
    fn verify_distinguishes_types_that_print_alike() {
        assert_eq!(
            verify("", "a: '1'\n", &expect("a: 1\n")),
            Err(Mismatch::Differs)
        );
        assert_eq!(
            verify("", "a: 1\n", &expect("a: '1'\n")),
            Err(Mismatch::Differs)
        );
        assert_eq!(
            verify("", "a: 'true'\n", &expect("a: true\n")),
            Err(Mismatch::Differs)
        );
        assert_eq!(verify("", "a:\n", &expect("a: null\n")), Ok(()));
        assert_eq!(verify("", "a: ~\n", &expect("a: null\n")), Ok(()));
        assert_eq!(
            verify("", "a: null\n", &expect("{}\n")),
            Err(Mismatch::Differs)
        );
        assert_eq!(
            verify("", "a: 1.0\n", &expect("a: 1\n")),
            Err(Mismatch::Differs)
        );
        assert_eq!(verify("", "a: 0x10\n", &expect("a: 16\n")), Ok(()));
    }

    #[test]
    fn verify_quoting_style_and_comments_do_not_matter() {
        let expected = expect("a: x\nb: [1, 2]\n");
        assert_eq!(
            verify("", "a: \"x\" # c\nb:\n  - 1\n  - 2\n# tail\n", &expected),
            Ok(())
        );
        assert_eq!(verify("", "---\na: 'x'\nb: [1,2]\n", &expected), Ok(()));
    }

    #[test]
    fn verify_unparsable_input_carries_a_message() {
        let expected = expect("a: 1\n");
        for bad in [
            "a: [\n",
            "a: 1\n\tb: 2\n",
            "a: 1\na: 2\n",
            "a: 1\n---\nb: 2\n",
        ] {
            match verify("", bad, &expected) {
                Err(Mismatch::Unparsable(m)) => assert!(!m.is_empty(), "{bad:?}"),
                other => panic!("{bad:?}: {other:?}"),
            }
        }
    }

    #[test]
    fn verify_an_anchor_or_alias_is_a_difference_even_when_the_value_is_equal() {
        let expected = expect("a: 1\nb: 1\n");
        assert_eq!(
            verify("", "a: &x 1\nb: *x\n", &expected),
            Err(Mismatch::Differs)
        );
        assert_eq!(verify("", "a: 1\nb: 1\n", &expected), Ok(()));
    }

    /// A `*` or `&` the parser reads as data is no anchor or alias, in the
    /// edit's result as in the file it started from.
    #[test]
    fn verify_a_star_in_a_comment_or_scalar_is_no_difference() {
        let text = "# the *arr stack\na: 0 */6 * * *\nb: groups[*] && x\n";
        assert_eq!(verify(text, text, &expect(text)), Ok(()));
    }

    #[test]
    fn verify_empty_documents() {
        assert_eq!(verify("", "", &Value::Null), Ok(()));
        assert_eq!(verify("", "---\n", &Value::Null), Ok(()));
        assert_eq!(verify("", "# only a comment\n", &Value::Null), Ok(()));
        assert_eq!(verify("", "{}\n", &expect("{}\n")), Ok(()));
        assert_eq!(verify("", "", &expect("{}\n")), Err(Mismatch::Differs));
    }

    #[test]
    fn verify_tagged_values_are_not_the_plain_value() {
        // characterized: an edit that adds or drops a custom tag differs.
        // characterized: the parsed value holds no tag, so this is the tag check on
        // the texts, not the value comparison.
        assert_eq!(
            verify("a: x\n", "a: !custom x\n", &expect("a: x\n")),
            Err(Mismatch::Differs)
        );
        assert_eq!(
            verify("a: !custom x\n", "a: x\n", &expect("a: x\n")),
            Err(Mismatch::Differs)
        );
        // A tag moved to another node differs too.
        assert_eq!(
            verify(
                "a: !reset []\nb: []\n",
                "a: []\nb: !reset []\n",
                &expect("a: []\nb: []\n")
            ),
            Err(Mismatch::Differs)
        );
        assert_eq!(
            verify("a: !custom x\n", "a: !custom x\n", &expect("a: x\n")),
            Ok(())
        );
        // A tag kept on a node whose value changed, or dropped with its node,
        // is no difference.
        assert_eq!(
            verify(
                "a: !override\n- x\nb: 1\n",
                "a: !override\n- x\n- y\nb: 1\n",
                &expect("a: [x, y]\nb: 1\n")
            ),
            Ok(())
        );
        assert_eq!(
            verify("a: !reset []\nb: 1\n", "b: 1\n", &expect("b: 1\n")),
            Ok(())
        );
        // A tag on a key is kept with the key.
        assert_eq!(
            verify("!k a: 1\n", "a: 1\n", &expect("a: 1\n")),
            Err(Mismatch::Differs)
        );
    }

    #[test]
    fn verify_merge_keys_are_not_applied() {
        // characterized: `<<` is an ordinary key to the parser (and an alias
        // is refused anyway), so a merge cannot hide behind equality.
        assert_eq!(
            verify("", "a:\n  <<: {x: 1}\n", &expect("a:\n  x: 1\n")),
            Err(Mismatch::Differs)
        );
    }

    #[test]
    fn layout_refuses_tabs_and_several_documents() {
        assert!(check_layout(&Doc::new("---\na: 1\n")).is_ok());
        assert!(
            check_layout(&Doc::new("a:\n\tb: 1\n"))
                .unwrap_err()
                .contains("tab")
        );
        assert!(
            check_layout(&Doc::new("a: 1\n---\nb: 2\n"))
                .unwrap_err()
                .contains("several")
        );
    }
}
