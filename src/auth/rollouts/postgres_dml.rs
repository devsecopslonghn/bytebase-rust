//! Regex fragments shared by PostgreSQL execution and backup preview.
pub(super) const IDENTIFIER: &str = r#"(?:[a-z_][a-z_0-9]*|"(?u:[^"\x00\r\n]|"")+")"#;
// Ordinary strings only. Backslash behavior depends on the server's
// standard_conforming_strings setting. Quotes escape by doubling.
pub(in crate::auth) const TEXT: &str = r"'(?u:[^'\\\x00\r\n]|'')*'";
pub(super) fn literal() -> String {
    format!(r"(?:-?[0-9]+(?:\.[0-9]+)?|NULL|TRUE|FALSE|{TEXT})")
}

// Restrict the arithmetic operand to an unsigned decimal. In particular,
// subtraction must never absorb a second minus and turn into a comment.
pub(super) fn assigned_value(id: &str) -> String {
    let literal = literal();
    // Named SQL expressions only. Keep argument commas inside the value
    // so rollback extracts exactly the columns on the left of each SET.
    let nullable = format!(r"(?:COALESCE|NULLIF)\s*\(\s*{id}\s*,\s*{literal}\s*\)");
    format!(
        r"(?:DEFAULT|{nullable}|{literal}|{id}\s*\|\|\s*{TEXT}|{id}\s*[+*/-]\s*[0-9]+(?:\.[0-9]+)?)"
    )
}

// The identifier fragment also matches reserved words. DEFAULT cannot be
// an operand, but quoted identifiers and literals may contain that word.
pub(super) fn valid_defaults(assignments: &str) -> bool {
    static TOKENS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(&format!(r"(?i-u){TEXT}|{IDENTIFIER}")).unwrap()
    });
    TOKENS.find_iter(assignments).all(|token| {
        if !token.as_str().eq_ignore_ascii_case("DEFAULT") {
            return true;
        }
        let rest = assignments[token.end()..].trim_ascii_start();
        assignments[..token.start()].trim_ascii_end().ends_with('=')
            && (rest.is_empty() || rest.starts_with(','))
    })
}

// Conditions are intentionally distinct from SET assignments. Keep all
// groups noncapturing so backup ranges retain their table and column slots.
pub(super) fn predicate() -> String {
    let literal = literal();
    let list = format!(r"\(\s*{literal}(?:\s*,\s*{literal})*\s*\)");
    let comparison = format!(r"\s*(?:=|<>|!=|<=|>=|<|>)\s*{literal}");
    let test =
        format!(r"\s+(?:IS\s+(?:NOT\s+)?(?:NULL|TRUE|FALSE|UNKNOWN)|(?:NOT\s+)?IN\s*{list})");
    let range = format!(r"\s+(?:NOT\s+)?BETWEEN\s+{literal}\s+AND\s+{literal}");
    let distinct = format!(r"\s+IS\s+(?:NOT\s+)?DISTINCT\s+FROM\s+{literal}");
    // Keep a pattern and its optional one-character escape in the same term.
    // The database applies the original collation and wildcard semantics.
    let pattern = format!(r"\s+(?:NOT\s+)?I?LIKE\s+{TEXT}(?:\s+ESCAPE\s+'[!#@~]')?");
    let term = format!(r"{IDENTIFIER}(?:{comparison}|{test}|{range}|{distinct}|{pattern})");
    // One explicit grouping level. Keep the original text and PostgreSQL
    // precedence when copying rows and when logging rollback ranges.
    let join = r"\s+(?:AND|OR)\s+";
    // NOT binds to a predicate (including BETWEEN) or the entire group.
    // Keep it in the captured SQL so backup and execution agree on NULL.
    let term = format!(r"(?:NOT\s+)?{term}");
    let group = format!(r"(?:NOT\s+)?\(\s*{term}(?:{join}{term})*\s*\)");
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
