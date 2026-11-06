//! Making node- and container-derived text safe to print on a terminal.
//!
//! Text that came from a node (container output, compose progress, directory
//! names, helper messages) reaches the operator's terminal through the CLI and
//! the TUI. A control character in it is not text to a terminal: an escape
//! introducer starts a command (set the title, move the cursor, write the
//! clipboard through OSC 52). The CLI edge therefore renders every control
//! character visibly before printing, with the two functions here.
//!
//! This is a *display* rule, applied last, after [`crate::line`] has decided
//! where a line ends: it never changes data on the wire, in `--json` output or
//! in an MCP result, and it is not a trim. A character is replaced by its
//! `\u{..}` escape (or `\r`, `\n`), never dropped, so what the node sent stays
//! readable.
//!
//! What is escaped: the C0 controls (U+0000..U+001F, ESC, BEL and backspace
//! included), DEL (U+007F), the C1 controls (U+0080..U+009F, whose U+009B is a
//! one-character CSI), and the invisible formatting characters that reorder or
//! hide text (bidi overrides and isolates, zero-width characters, the line
//! and paragraph separators, the BOM, the soft hyphen). A tab is kept. A line
//! feed is kept by [`escape_text`] (multi-line text) and escaped by
//! [`escape_line`] (one line); a carriage return is kept only in a `\r\n` pair
//! of multi-line text, since a lone one rewrites the line it follows.

use std::borrow::Cow;

/// `s` for printing as one line: every control and invisible character
/// escaped, a tab kept. A line feed or carriage return in `s` is escaped too,
/// so the result stays on one line.
pub fn escape_line(s: &str) -> Cow<'_, str> {
    escape(s, false)
}

/// `s` for printing as several lines: as [`escape_line`], but a line feed is
/// kept, and so is a carriage return directly before one.
pub fn escape_text(s: &str) -> Cow<'_, str> {
    escape(s, true)
}

fn needs_escape(c: char) -> bool {
    c != '\t' && (c.is_control() || is_invisible(c))
}

/// The characters Unicode classes as invisible formatting (`Cf`, `Zl`, `Zp`)
/// that can reorder or hide what is shown. A subset: the ones that matter in
/// a terminal line.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

fn escape(s: &str, multi_line: bool) -> Cow<'_, str> {
    if !s.chars().any(needs_escape) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\n' if multi_line => out.push('\n'),
            '\r' if multi_line && chars.peek() == Some(&'\n') => out.push('\r'),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if needs_escape(c) => out.extend(c.escape_unicode()),
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_borrowed_unchanged() {
        for s in ["", "hello world", "tab\there", "ünïcode ✓", "a  trailing "] {
            assert!(matches!(escape_line(s), Cow::Borrowed(_)), "{s:?}");
            assert_eq!(escape_text(s), s);
        }
    }

    #[test]
    fn escape_introducers_are_rendered_visibly() {
        assert_eq!(escape_line("\u{1b}[31mred"), "\\u{1b}[31mred");
        assert_eq!(escape_line("a\u{7}b"), "a\\u{7}b");
        assert_eq!(escape_line("\u{8}"), "\\u{8}");
        assert_eq!(escape_line("\u{0}"), "\\u{0}");
        // An OSC 52 clipboard write: ESC ] 52 ; c ; <base64> BEL.
        let osc = "\u{1b}]52;c;aGVsbG8=\u{7}";
        let shown = escape_line(osc);
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        assert_eq!(shown, "\\u{1b}]52;c;aGVsbG8=\\u{7}");
    }

    #[test]
    fn del_and_c1_controls_are_escaped() {
        assert_eq!(escape_line("\u{7f}"), "\\u{7f}");
        for c in '\u{80}'..='\u{9f}' {
            let s = c.to_string();
            let shown = escape_line(&s);
            assert!(!shown.chars().any(char::is_control), "{c:?}");
        }
        // U+009B is a one-character CSI.
        assert_eq!(escape_line("\u{9b}2J"), "\\u{9b}2J");
    }

    #[test]
    fn invisible_formatting_characters_are_escaped() {
        assert_eq!(escape_line("a\u{202e}b"), "a\\u{202e}b");
        assert_eq!(escape_line("a\u{200b}b"), "a\\u{200b}b");
        assert_eq!(escape_line("\u{feff}x"), "\\u{feff}x");
        assert_eq!(escape_line("a\u{2028}b"), "a\\u{2028}b");
    }

    #[test]
    fn tab_is_kept() {
        assert_eq!(escape_line("a\tb"), "a\tb");
        assert_eq!(escape_text("a\tb\n"), "a\tb\n");
    }

    #[test]
    fn line_feed_and_carriage_return_depend_on_the_sink() {
        assert_eq!(escape_line("a\nb\rc"), "a\\nb\\rc");
        assert_eq!(escape_text("a\nb\r\nc"), "a\nb\r\nc");
        // A lone carriage return rewrites the line: never kept.
        assert_eq!(escape_text("a\rb"), "a\\rb");
        assert_eq!(escape_text("a\r\rb\n"), "a\\r\\rb\n");
        assert_eq!(escape_text("a\r\r\nb"), "a\\r\r\nb");
    }
}
