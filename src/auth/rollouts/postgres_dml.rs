//! Regex fragments shared by PostgreSQL execution and backup preview.
pub(super) const IDENTIFIER: &str = r#"(?:[a-z_][a-z_0-9]*|"(?u:[^"\x00\r\n]|"")+")"#;
// Ordinary strings only. Backslash behavior depends on the server's
// standard_conforming_strings setting. Quotes escape by doubling.
pub(super) const LITERAL: &str =
    r"(?:-?[0-9]+(?:\.[0-9]+)?|NULL|TRUE|FALSE|'(?u:[^'\\\x00\r\n]|'')*')";

// Restrict the arithmetic operand to an unsigned decimal. In particular,
// subtraction must never absorb a second minus and turn into a comment.
pub(super) fn assigned_value(id: &str) -> String {
    format!(r"(?:{LITERAL}|{id}\s*[+*/-]\s*[0-9]+(?:\.[0-9]+)?)")
}

// Conditions are intentionally distinct from SET assignments. Keep all
// groups noncapturing so backup ranges retain their table and column slots.
pub(super) fn predicate() -> String {
    let list = format!(r"\(\s*{LITERAL}(?:\s*,\s*{LITERAL})*\s*\)");
    let comparison = format!(r"\s*(?:=|<>|!=|<=|>=|<|>)\s*{LITERAL}");
    let test =
        format!(r"\s+(?:IS\s+(?:NOT\s+)?(?:NULL|TRUE|FALSE|UNKNOWN)|(?:NOT\s+)?IN\s*{list})");
    let range = format!(r"\s+(?:NOT\s+)?BETWEEN\s+{LITERAL}\s+AND\s+{LITERAL}");
    let distinct = format!(r"\s+IS\s+(?:NOT\s+)?DISTINCT\s+FROM\s+{LITERAL}");
    let term = format!(r"{IDENTIFIER}(?:{comparison}|{test}|{range}|{distinct})");
    // One explicit grouping level. Keep the original text and PostgreSQL
    // precedence when copying rows and when logging rollback ranges.
    let join = r"\s+(?:AND|OR)\s+";
    let group = format!(r"\(\s*{term}(?:{join}{term})*\s*\)");
    let condition = format!(r"(?:{term}|{group})");
    format!(r"{condition}(?:{join}{condition})*")
}

pub(super) fn identifier(raw: &str) -> String {
    if raw.starts_with('"') {
        raw[1..raw.len() - 1].replace("\"\"", "\"")
    } else {
        raw.to_ascii_lowercase()
    }
}

// PostgreSQL locations use character columns with CRLF as one newline.
pub(super) fn advance((mut line, mut col): (u64, u64), text: &str) -> (u64, u64) {
    let mut cr = false;
    for ch in text.chars() {
        match ch {
            '\n' if cr => {}
            '\r' | '\n' => {
                line += 1;
                col = 0;
            }
            _ => col += 1,
        }
        cr = ch == '\r';
    }
    (line, col)
}
